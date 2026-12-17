package org.csploit.android

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.os.Bundle
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.csploit.android.core.AppLog
import org.csploit.android.core.ManagedReceiver
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
import org.csploit.android.ui.compose.CSploitTheme
import org.csploit.android.ui.compose.CfgBottomNav
import org.csploit.android.ui.compose.CfgBrandTopBar
import org.csploit.android.ui.compose.CfgCard
import org.csploit.android.ui.compose.CfgChip
import org.csploit.android.ui.compose.CfgChipKind
import org.csploit.android.ui.compose.CfgDialog
import org.csploit.android.ui.compose.CfgDialogHost
import org.csploit.android.ui.compose.CfgDialogState
import org.csploit.android.ui.compose.CfgOutlineButton
import org.csploit.android.ui.compose.CfgPrimaryButton
import org.csploit.android.ui.compose.CfgScreen
import org.csploit.android.ui.compose.CfgWarning
import org.csploit.android.services.UpdateChecker
import org.csploit.android.services.UpdateFlow
import org.csploit.android.services.UpdateService
import org.csploit.android.update.ComponentNames
import org.csploit.android.update.ComponentRegistry
import org.csploit.android.update.InstalledVersions
import org.csploit.android.update.Update
import org.csploit.android.update.UpdateHistory
import org.csploit.android.update.UpdateManifest
import org.csploit.android.update.VersionCompare
import java.io.File
import java.text.DateFormat
import java.util.Date

/**
 * Pantalla 03 de la imagen de referencia: solo «Actualizaciones»,
 * menú/pantalla independiente (Ajustes es un apartado propio,
 * [SettingsUiActivity], desde el que se accede aquí).
 *
 * Todo es real: el banner y los chips salen del último resultado
 * persistido del comprobador ([UpdateChecker]/
 * [UpdateHistory]) y de sus broadcasts, las tarjetas del
 * [ComponentRegistry] con la versión instalada leída de
 * disco ([InstalledVersions]) y «Actualizar» pide la
 * instalación por el único camino ([UpdateFlow]); sin clave
 * de firma o sin manifiesto firmado lo dice y no promete nada.
 * Los diálogos de aviso/auto-descarga son solo de MainFragment:
 * esta pantalla observa, no duplica el manejo.
 *
 * Migrada a Compose puro (setContent): banner, tarjetas de
 * componentes y barra inferior son composables; el estado real
 * del comprobador se observa con un tick de refresco.
 */
class UpdatesSettingsActivity : AppCompatActivity() {

    private val dialogs = CfgDialogState()
    private var uiTick by mutableIntStateOf(0)

    /** Componentes en orden de pantalla y version instalada real. */
    private var mComponents: List<ComponentRegistry.Info> = emptyList()
    private var mInstalled: Map<String, String> = emptyMap()

    private var mCompatibleSummary: String? = null
    private var mIncompatibleSummary: String? = null
    private var mStatus: String? = null
    private var mPendingUpdate: Update? = null
    private val mPendingUpdates: MutableMap<String, Update> = HashMap()
    private var mChecking: Boolean = false
    private var mInstalling: Boolean = false
    private var mInstallAfterCheckId: String? = null
    private var mInstallAfterCheckDownload: Boolean = false
    private var mInstallingDownload: Boolean = false
    private var mInstallingId: String? = null
    private var mInstallPercent: Int = 0
    private var mInstallPhase: String? = null
    private var mHasResult: Boolean = false
    private val mCompatibleIds: MutableSet<String> = HashSet()
    private val mIncompatibleIds: MutableSet<String> = HashSet()
    private val mDetailById: MutableMap<String, String> = HashMap()
    private val mReasonById: MutableMap<String, String> = HashMap()
    private var mChangelogs: MutableMap<String, String> = HashMap()
    private var mOfferedById: Map<String, String> = HashMap()
    private val mReceiver: UpdateReceiver = UpdateReceiver()

    override fun onCreate(savedInstanceState: Bundle?) {
        val themePrefs: SharedPreferences =
            getSharedPreferences("THEME", 0)
        val dark = themePrefs.getBoolean("isDark", true)
        setTheme(if (dark) R.style.DarkTheme else R.style.AppTheme)
        super.onCreate(savedInstanceState)
        supportActionBar?.hide()

        AppLog.navigation("Actualizaciones abierta")
        loadPersistedState()
        buildComponentCards()
        applyState()
        setContent {
            CSploitTheme(dark = dark) {
                UpdatesScreen()
                CfgDialogHost(dialogs)
            }
        }
        mReceiver.register(this)
        // Comprobar al abrir (solo comprobar, nunca descargar
        // sin pulsar): antes esta pantalla no comprobaba nada y
        // si no había resultado persistido las tarjetas quedaban
        // sin versión disponible y sin nada que descargar.
        val lastCheck = System.getSettings().getLong(
            "PREF_UPDATES_LAST_CHECK", 0
        )
        if (!mHasResult || java.lang.System.currentTimeMillis()
            - lastCheck > 2L * 60L * 1000L
        )
            startCheck()
    }

    override fun onResume() {
        super.onResume()
        // Puede haber habido una comprobación/instalación con la
        // pantalla en segundo plano: se relee el estado persistido.
        loadPersistedState()
        applyState()
        refreshInstalledVersions()
        uiTick++
    }

    override fun onDestroy() {
        mReceiver.unregister()
        super.onDestroy()
    }

    // ---------------------------------------------------------------
    // Pantalla Compose
    // ---------------------------------------------------------------

    @Composable
    private fun UpdatesScreen() {
        @Suppress("UNUSED_EXPRESSION")
        uiTick
        CfgScreen(bottomBar = { CfgBottomNav(this, BottomNav.SETTINGS) }) {
            // Marca aprobada + engranaje a los ajustes completos
            // (antes ActionBar con titulo y menu).
            CfgBrandTopBar(onBack = { finish() }) {
                Image(
                    painter = painterResource(R.drawable.ic_hex_settings),
                    contentDescription = stringResource(
                        R.string.ui_all_settings
                    ),
                    modifier = Modifier
                        .size(44.dp)
                        .clip(androidx.compose.foundation.shape.CircleShape)
                        .background(
                            MaterialTheme.colorScheme
                                .surfaceContainerHigh
                        )
                        .clickable {
                            startActivity(
                                Intent(
                                    this@UpdatesSettingsActivity,
                                    SettingsActivity::class.java
                                )
                            )
                        }
                        .padding(4.dp),
                    contentScale = ContentScale.Fit
                )
            }
            Spacer(modifier = Modifier.height(18.dp))
            Text(
                stringResource(R.string.ui_updates_settings),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.headlineMedium
            )
            Text(
                stringResource(R.string.ui_keep_updated),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 14.sp,
                modifier = Modifier.padding(top = 4.dp, bottom = 20.dp)
            )

            // Banner de estado real del comprobador.
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(24.dp))
                    .background(
                        MaterialTheme.colorScheme.primaryContainer
                    )
                    .padding(18.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(52.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(
                            MaterialTheme.colorScheme
                                .surfaceContainerHigh
                        ),
                    contentAlignment = Alignment.Center
                ) {
                    Image(
                        painter = painterResource(
                            R.drawable.ic_hex_download
                        ),
                        contentDescription = null,
                        modifier = Modifier.size(28.dp),
                        contentScale = ContentScale.Fit
                    )
                }
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .padding(start = 12.dp)
                ) {
                    Text(
                        bannerTitle(),
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        lastCheckText(),
                        color = MaterialTheme.colorScheme
                            .onSurfaceVariant,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(top = 2.dp)
                    )
                }
                Spacer(modifier = Modifier.width(10.dp))
                CfgOutlineButton(
                    text = stringResource(R.string.ui_review),
                    enabled = !mChecking && !mInstalling,
                    textColor = MaterialTheme.colorScheme.secondary
                ) {
                    AppLog.button("Actualizaciones: Revisar ahora")
                    startCheck()
                }
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 28.dp, bottom = 14.dp)
            ) {
                Box(
                    modifier = Modifier
                        .width(4.dp)
                        .height(20.dp)
                        .clip(RoundedCornerShape(2.dp))
                        .background(
                            MaterialTheme.colorScheme.primary
                        )
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text(
                    stringResource(R.string.ui_components),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    stringResource(R.string.ui_view_history),
                    color = MaterialTheme.colorScheme.secondary,
                    fontSize = 13.sp,
                    modifier = Modifier
                        .clickable {
                            AppLog.button(
                                "Actualizaciones: Ver historial"
                            )
                            showHistory()
                        }
                        .padding(
                            start = 8.dp, top = 4.dp,
                            end = 4.dp, bottom = 4.dp
                        )
                )
            }

            for (info in mComponents) {
                if (!info.consumable)
                    continue
                ComponentCard(info)
                Spacer(modifier = Modifier.height(12.dp))
            }
        }
    }

    private fun bannerTitle(): String {
        return when {
            mInstalling -> (mInstallPhase ?: "Descargando") +
                (if (mInstallingId != null)
                    " " + mInstallingId else "") +
                "… " + mInstallPercent + "%"
            mChecking -> getString(R.string.ui_checking)
            mCompatibleIds.isNotEmpty() -> getString(
                R.string.ui_updates_available, mCompatibleIds.size
            )
            mIncompatibleIds.isNotEmpty() ->
                getString(R.string.ui_not_compatible)
            mStatus != null -> getString(
                if (UpdateManifest.isPublicKeyConfigured())
                    R.string.ui_no_manifest
                else
                    R.string.ui_no_signing_key
            )
            mHasResult -> getString(R.string.ui_up_to_date)
            // Aún no se ha comprobado: no se afirma que falte el
            // manifiesto ni que todo esté actualizado.
            else -> getString(R.string.ui_not_checked_yet)
        }
    }

    /** Tarjeta de componente: icono, nombre, version, chip y botones. */
    @Composable
    private fun ComponentCard(info: ComponentRegistry.Info) {
        val compatible = mCompatibleIds.contains(info.id)
        val incompatible = !compatible &&
            mIncompatibleIds.contains(info.id)
        val installingThis = mInstalling && info.id == mInstallingId
        // Durante la comprobación siguen pulsables: el toque se
        // encola y se instala al llegar el manifiesto. Solo se
        // bloquean instalando otro.
        val installEnabled = !mInstalling || installingThis

        CfgCard {
            Column(modifier = Modifier.padding(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Image(
                        painter = painterResource(componentIcon(info)),
                        contentDescription = null,
                        modifier = Modifier.size(40.dp).padding(2.dp),
                        contentScale = ContentScale.Fit
                    )
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .padding(start = 12.dp)
                    ) {
                        Text(
                            ComponentNames.displayName(this@UpdatesSettingsActivity, info),
                            color = MaterialTheme.colorScheme.onSurface,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            versionText(info),
                            color = MaterialTheme.colorScheme
                                .onSurfaceVariant,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(top = 2.dp)
                        )
                    }
                    if (compatible || incompatible) {
                        Spacer(modifier = Modifier.width(8.dp))
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(
                                    if (compatible)
                                        MaterialTheme.colorScheme
                                            .primaryContainer
                                    else
                                        org.csploit.android.ui.compose
                                            .CSploitTokens.AmberContainer
                                )
                                .padding(
                                    horizontal = 9.dp, vertical = 3.dp
                                )
                        ) {
                            Image(
                                painter = painterResource(
                                    if (compatible)
                                        R.drawable.ic_hex_check
                                    else
                                        R.drawable.ic_hex_warning
                                ),
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                                contentScale = ContentScale.Fit
                            )
                            Text(
                                stringResource(
                                    if (compatible)
                                        R.string.ui_compatible
                                    else
                                        R.string.ui_not_compatible
                                ),
                                color = if (compatible)
                                    MaterialTheme.colorScheme.primary
                                else CfgWarning,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier.padding(start = 4.dp)
                            )
                        }
                    }
                }

                // Los tres botones juntos y SIEMPRE visibles:
                // Descargar, Actualizar y Ver cambios.
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 10.dp)
                ) {
                    CfgPrimaryButton(
                        text = if (installingThis && mInstallingDownload)
                            (mInstallPhase ?: "Descargando") +
                                "… " + mInstallPercent + "%"
                        else stringResource(R.string.ui_download),
                        enabled = installEnabled,
                        modifier = Modifier.weight(1f)
                    ) { onInstallClicked(info, true) }
                    Spacer(modifier = Modifier.width(8.dp))
                    CfgOutlineButton(
                        text = if (installingThis && !mInstallingDownload)
                            (mInstallPhase ?: "Descargando") +
                                "… " + mInstallPercent + "%"
                        else stringResource(R.string.ui_update),
                        enabled = installEnabled,
                        modifier = Modifier.weight(1f)
                    ) { onInstallClicked(info, false) }
                    Spacer(modifier = Modifier.width(8.dp))
                    CfgOutlineButton(
                        text = stringResource(R.string.ui_view_changes),
                        modifier = Modifier.weight(1f)
                    ) { onChangesClicked(info) }
                }

                if (installingThis) {
                    LinearProgressIndicator(
                        progress = { mInstallPercent / 100f },
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 10.dp)
                    )
                }

                var reason: String? = if (incompatible)
                    mReasonById[info.id] else null
                if (reason == null && !info.consumable)
                    reason = stringResource(R.string.ui_not_consumable)
                if (!reason.isNullOrEmpty()) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(top = 8.dp)
                    ) {
                        Image(
                            painter = painterResource(
                                R.drawable.ic_hex_warning
                            ),
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                            contentScale = ContentScale.Fit
                        )
                        Text(
                            reason,
                            color = CfgWarning,
                            fontSize = 12.sp,
                            modifier = Modifier.padding(start = 6.dp)
                        )
                    }
                }
            }
        }
    }

    private fun componentIcon(info: ComponentRegistry.Info): Int {
        return when (info.kind) {
            ComponentRegistry.Kind.APK,
            ComponentRegistry.Kind.CORE -> R.drawable.ic_csploit_logo
            ComponentRegistry.Kind.DAEMON,
            ComponentRegistry.Kind.CLIENT -> R.drawable.ic_hex_shield
            ComponentRegistry.Kind.HANDLER -> R.drawable.ic_hex_puzzle
            ComponentRegistry.Kind.RUNTIME -> R.drawable.ic_hex_updates
            ComponentRegistry.Kind.DATA_SOURCE,
            ComponentRegistry.Kind.LIBRARY -> R.drawable.ic_hex_database
            ComponentRegistry.Kind.TOOL -> R.drawable.ic_hex_puzzle
            else -> R.drawable.ic_hex_puzzle
        }
    }

    // ---------------------------------------------------------------
    // Comprobador de actualizaciones
    // ---------------------------------------------------------------

    private fun startCheck() {
        if (mChecking || mInstalling)
            return
        AppLog.log(
            "ACTUALIZACIONES",
            "Comprobación de actualizaciones iniciada"
        )
        mChecking = true
        uiTick++
        UpdateChecker(this, true).start()
    }

    private inner class UpdateReceiver : ManagedReceiver() {
        private val mFilter: IntentFilter

        init {
            mFilter = IntentFilter()
            mFilter.addAction(UpdateChecker.UPDATE_CHECKING)
            mFilter.addAction(UpdateChecker.UPDATE_AVAILABLE)
            mFilter.addAction(UpdateChecker.UPDATE_NOT_AVAILABLE)
            mFilter.addAction(UpdateChecker.UPDATE_INCOMPATIBLE)
            mFilter.addAction(UpdateService.DONE)
            mFilter.addAction(UpdateService.ERROR)
            mFilter.addAction(UpdateService.PROGRESS)
        }

        override fun getFilter(): IntentFilter {
            return mFilter
        }

        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent == null)
                return
            val action: String? = intent.action
            if (action == null)
                return
            if (UpdateChecker.UPDATE_CHECKING == action) {
                mChecking = true
                AppLog.log("ACTUALIZACIONES", "Comprobando…")
            } else if (UpdateChecker.UPDATE_AVAILABLE == action) {
                mChecking = false
                mInstalling = false
                // El comprobador persistió el resultado antes de
                // anunciar: se lee de ahí (única fuente).
                loadPersistedState()
                AppLog.result(
                    "Actualizaciones: disponibles"
                            + (if (mCompatibleSummary != null)
                        "\n" + mCompatibleSummary else "")
                            + (if (mIncompatibleSummary != null)
                        "\n" + mIncompatibleSummary else "")
                            + (if (mStatus != null)
                        "\n" + mStatus else "")
                )
                val extra = intent.getSerializableExtra(
                    UpdateService.UPDATE
                )
                mPendingUpdate = if (extra is Update)
                    extra else null
                mPendingUpdates.clear()
                val queue = intent.getSerializableExtra(
                    UpdateChecker.EXTRA_UPDATES
                )
                if (queue is List<*>) {
                    for (item in queue) {
                        if (item !is Update)
                            continue
                        val candidate: Update = item
                        val id: String? = componentIdOf(candidate)
                        if (id != null)
                            mPendingUpdates[id] = candidate
                        if (id != null
                            && candidate.changelog != null
                        )
                            mChangelogs[id] =
                                candidate.changelog!!
                    }
                }
                if (mPendingUpdates.isEmpty()
                    && mPendingUpdate != null
                ) {
                    val id: String? = componentIdOf(mPendingUpdate!!)
                    if (id != null)
                        mPendingUpdates[id] = mPendingUpdate!!
                }
                if (mPendingUpdate != null
                    && mPendingUpdate!!.changelog != null
                ) {
                    val id: String? = componentIdOf(mPendingUpdate!!)
                    if (id != null)
                        mChangelogs[id] =
                            mPendingUpdate!!.changelog!!
                }
                // Dujani ya pulsó Actualizar en esta tarjeta: con
                // el Update ya en memoria se descarga ahora, sin
                // exigirle un segundo toque. Sin ese toque previo
                // (mInstallAfterCheckId == null) no se descarga
                // nada al abrir/comprobar, solo se avisa.
                if (mInstallAfterCheckId != null) {
                    val wanted: String = mInstallAfterCheckId!!
                    val download = mInstallAfterCheckDownload
                    mInstallAfterCheckId = null
                    val pending: Update? = mPendingUpdates[wanted]
                    val info: ComponentRegistry.Info? =
                        ComponentRegistry.get(wanted)
                    applyState()
                    uiTick++
                    if (pending != null && info != null) {
                        startInstall(info, pending, download)
                        return
                    }
                    if (info != null)
                        showNoInstallDialog(info)
                }
            } else if (UpdateChecker.UPDATE_INCOMPATIBLE == action
                || UpdateChecker.UPDATE_NOT_AVAILABLE
                == action
            ) {
                mChecking = false
                mPendingUpdate = null
                mPendingUpdates.clear()
                val wanted: String? = mInstallAfterCheckId
                mInstallAfterCheckId = null
                // Primero el resultado recién persistido (estado
                // y motivo reales de ESTA comprobación), luego
                // el diálogo: antes se enseñaba el estado viejo.
                loadPersistedState()
                if (wanted != null) {
                    val info: ComponentRegistry.Info? =
                        ComponentRegistry.get(wanted)
                    applyState()
                    uiTick++
                    if (info != null)
                        showNoInstallDialog(info)
                }
                AppLog.result(
                    "Actualizaciones: "
                            + (if (UpdateChecker.UPDATE_INCOMPATIBLE
                            == action
                        )
                        "hay no compatibles" else "sin novedades")
                            + (if (mIncompatibleSummary != null)
                        "\n" + mIncompatibleSummary else "")
                            + (if (mStatus != null)
                        "\n" + mStatus else "")
                )
            } else if (UpdateService.DONE == action) {
                // La activación (puntero + overlay + salud) ya la
                // hizo UpdateService vía UpdateFlow antes de DONE.
                // Se retira solo el instalado: el resto de
                // compatibles sigue instalable desde su tarjeta.
                mInstalling = false
                mInstallingId = null
                mInstallPercent = 100
                val done = intent.getSerializableExtra(
                    UpdateService.UPDATE
                )
                val doneId: String? = if (done is Update)
                    componentIdOf(done) else null
                if (doneId != null) {
                    // Ya está instalado: fuera de compatibles y
                    // del detalle "actual -> nueva"; la tarjeta
                    // muestra la versión instalada real de disco.
                    mCompatibleIds.remove(doneId)
                    mDetailById.remove(doneId)
                    Toast.makeText(
                        this@UpdatesSettingsActivity,
                        "Instalado: " + doneId + " "
                                + (done as Update).version,
                        Toast.LENGTH_LONG
                    ).show()
                }
                AppLog.result(
                    "Actualizaciones: instalado "
                            + (doneId ?: "componente")
                )
                if (doneId != null)
                    mPendingUpdates.remove(doneId)
                if (mPendingUpdate != null
                    && doneId != null
                    && doneId == componentIdOf(mPendingUpdate!!)
                )
                    mPendingUpdate = null
                refreshInstalledVersions()
            } else if (UpdateService.PROGRESS == action) {
                val current = intent.getSerializableExtra(
                    UpdateService.UPDATE
                )
                mInstalling = true
                mInstallingId = if (current is Update)
                    componentIdOf(current) else null
                mInstallPercent = intent.getIntExtra(
                    UpdateService.PERCENT, 0
                )
                mInstallPhase = intent.getStringExtra(
                    UpdateService.PHASE
                )
                // Solo banner y tarjeta en curso cambian de texto;
                // el tick recompone con el porcentaje real.
                uiTick++
                return
            } else if (UpdateService.ERROR == action) {
                val detail: String? = intent.getStringExtra(
                    UpdateService.MESSAGE_TEXT
                )
                AppLog.error(
                    "Actualizaciones: la instalación "
                            + "falló: " + detail
                )
                mInstalling = false
                mInstallingId = null
                val failed = intent.getSerializableExtra(
                    UpdateService.UPDATE
                )
                val retry: Update? = if (failed is Update)
                    failed else null
                if (!isFinishing) {
                    dialogs.show(
                        CfgDialog.Message(
                            title = "No se pudo actualizar",
                            message = detail ?: getString(
                                R.string.error_occured
                            ),
                            positiveLabel = if (retry != null)
                                "Reintentar" else "Aceptar",
                            onPositive = if (retry != null) {
                                {
                                    val id: String? =
                                        componentIdOf(retry)
                                    val info: ComponentRegistry.Info? =
                                        ComponentRegistry.get(id)
                                    if (info != null)
                                        startInstall(
                                            info, retry,
                                            mInstallingDownload
                                        )
                                }
                            } else null,
                            negativeLabel = if (retry != null)
                                "Cancelar" else null
                        )
                    )
                }
            } else {
                return
            }
            applyState()
            uiTick++
        }
    }

    /** Último resultado real persistido por el comprobador. */
    private fun loadPersistedState() {
        val prefs: SharedPreferences = System.getSettings()
        mCompatibleSummary = prefs.getString(
            UpdateHistory.PREF_LAST_COMPATIBLE, null
        )
        mIncompatibleSummary = prefs.getString(
            UpdateHistory.PREF_LAST_INCOMPATIBLE, null
        )
        mStatus = prefs.getString(
            UpdateHistory.PREF_LAST_STATUS,
            null
        )
        mChangelogs = HashMap(UpdateHistory.changelogs(prefs))
        mOfferedById = UpdateHistory.offeredVersions(prefs)
        mHasResult = prefs.getLong(
            UpdateHistory.PREF_LAST_RESULT_AT,
            0
        ) > 0
    }

    /**
     * Deriva los conjuntos compatible/no compatible y el detalle por
     * componente de los resúmenes reales del comprobador, con el
     * formato "[COMPATIBLE] Nombre visible (id): actual -> nueva" /
     * "[NO COMPATIBLE] Nombre visible (id): actual -> nueva (motivo)".
     * También acepta el formato antiguo "[COMPATIBLE] id: ...".
     */
    private fun applyState() {
        mCompatibleIds.clear()
        mIncompatibleIds.clear()
        mDetailById.clear()
        mReasonById.clear()
        parseSummary(mCompatibleSummary, true)
        parseSummary(mIncompatibleSummary, false)
        // El resumen persistido puede ser anterior a una
        // instalación: si la versión instalada real ya alcanza la
        // ofrecida, no se sigue ofreciendo Actualizar.
        val installedNow: Map<String, String> = readInstalledVersions()
        val it: MutableIterator<String> =
            mCompatibleIds.iterator()
        while (it.hasNext()) {
            val id: String = it.next()
            val offered: String? = offeredVersion(mDetailById[id])
            val installed: String? = installedNow[id]
            if (offered != null && installed != null
                && VersionCompare
                    .compare(installed, offered) >= 0
            ) {
                it.remove()
                mDetailById.remove(id)
            }
        }
        // Camino heredado sin manifiesto: el Update recibido es la
        // única actualización compatible conocida.
        if (mPendingUpdate != null && mCompatibleSummary == null) {
            val id: String? = componentIdOf(mPendingUpdate!!)
            if (id != null) {
                mCompatibleIds.add(id)
                if (mPendingUpdate!!.prompt != null)
                    mDetailById[id] = mPendingUpdate!!.prompt!!
            }
        }
    }

    private fun parseSummary(summary: String?, compatible: Boolean) {
        if (summary == null)
            return
        for (line in summary.split("\n")) {
            val bracket = line.indexOf("] ")
            val colon = if (bracket < 0) -1 else line.indexOf(':', bracket)
            if (bracket < 0 || colon < 0)
                continue
            val head = line.substring(bracket + 2, colon).trim()
            var id = head
            val openId = head.lastIndexOf(" (")
            if (openId >= 0 && head.endsWith(")"))
                id = head.substring(openId + 2, head.length - 1)
                    .trim()
            if (id.isEmpty())
                continue
            if (compatible)
                mCompatibleIds.add(id)
            else
                mIncompatibleIds.add(id)
            mDetailById[id] = line.trim()
            if (!compatible) {
                // Motivo: paréntesis tras la flecha, no el (id) de
                // la cabecera ni el de nombres como «Aplicación (APK)».
                val arrow = line.indexOf(" -> ")
                val open = if (arrow < 0) -1 else line.indexOf('(', arrow)
                val close = line.lastIndexOf(')')
                if (open >= 0 && close > open)
                    mReasonById[id] =
                        line.substring(open + 1, close).trim()
            }
        }
    }

    private fun lastCheckText(): String {
        val lastCheck = System.getSettings().getLong(
            "PREF_UPDATES_LAST_CHECK", 0
        )
        val `when` = if (lastCheck > 0)
            DateFormat.getDateTimeInstance(
                DateFormat.MEDIUM,
                DateFormat.SHORT
            ).format(Date(lastCheck))
        else
            getString(R.string.ui_never)
        return getString(R.string.ui_last_check, `when`)
    }

    private fun showHistory() {
        val message = StringBuilder(lastCheckText())
        val entries: List<Array<String>> =
            UpdateHistory.entries(System.getSettings())
        if (entries.isEmpty()) {
            message.append("\n\n")
                .append(getString(R.string.ui_history_empty))
        } else {
            val format: DateFormat = DateFormat.getDateTimeInstance(
                DateFormat.MEDIUM, DateFormat.SHORT
            )
            for (entry in entries) {
                message.append("\n\n")
                    .append(
                        format.format(
                            Date(
                                entry[0].toLong()
                            )
                        )
                    )
                    .append(" · ").append(entry[1])
                if (entry[2].isNotEmpty())
                    message.append("\n").append(entry[2])
            }
        }
        showDialog(
            getString(R.string.ui_view_history),
            message.toString()
        )
    }

    private fun showDialog(title: String, message: String) {
        if (isFinishing)
            return
        dialogs.show(
            CfgDialog.Message(
                title = title,
                message = message,
                positiveLabel = getString(android.R.string.ok)
            )
        )
    }

    // ---------------------------------------------------------------
    // Tarjetas de componentes
    // ---------------------------------------------------------------

    private fun readInstalledVersions(): Map<String, String> {
        return InstalledVersions.readAll(
            filesDir,
            File(System.getRubyPath()),
            File(System.getMsfPath()),
            System.getAppVersionName()
        )
    }

    private fun buildComponentCards() {
        mInstalled = readInstalledVersions()
        val ordered: MutableList<ComponentRegistry.Info> = ArrayList()
        val priority: MutableSet<String> = HashSet()
        for (id in PRIORITY_IDS) {
            val info: ComponentRegistry.Info? =
                ComponentRegistry.get(id)
            if (info != null) {
                ordered.add(info)
                priority.add(id)
            }
        }
        for (info in ComponentRegistry.all())
            if (!priority.contains(info.id))
                ordered.add(info)
        mComponents = ordered
    }

    private fun refreshInstalledVersions() {
        mInstalled = readInstalledVersions()
        uiTick++
    }

    /**
     * true si la última comprobación trajo un manifiesto firmado
     * verificado: clave configurada, resultado guardado y sin
     * estado de «sin manifiesto» (UpdateChecker solo deja el
     * estado a null en el camino firmado).
     */
    private fun hasSignedManifest(): Boolean {
        return UpdateManifest.isPublicKeyConfigured()
                && mHasResult && mStatus == null
    }

    private fun versionText(info: ComponentRegistry.Info): String {
        // Estado real desde disco (InstalledVersions) y versión
        // disponible del manifiesto firmado: nunca «Instalada:
        // Desconocido». Sin versión en disco es «No descargado»
        // (con la disponible si el manifiesto la trae); con
        // versión en disco, la real y la disponible.
        var offered: String? = mOfferedById[info.id]
        if (offered == null)
            offered = offeredVersion(mDetailById[info.id])
        val installed = mInstalled[info.id]
        if (installed == null) {
            var text = getString(R.string.ui_not_downloaded)
            if (offered != null)
                text = text + " · " + getString(
                    R.string.ui_available_version, offered
                )
            return text
        }
        var text = getString(R.string.ui_installed_version, installed)
        if (offered != null)
            text = text + " · " + getString(
                R.string.ui_available_version, offered
            )
        return text
    }

    /**
     * Descargar (download=true): instala si no está instalado.
     * Actualizar (download=false): instala solo si hay versión
     * más nueva compatible. En el caso contrario cada botón lo
     * dice con el estado real, sin fingir una descarga.
     */
    private fun onInstallClicked(
        info: ComponentRegistry.Info,
        download: Boolean
    ) {
        AppLog.button(
            "Actualizaciones: "
                    + (if (download) "Descargar " else "Actualizar ")
                    + ComponentNames.displayName(this, info)
                    + " (" + info.id + ")"
        )
        if (mInstalling)
            return
        refreshInstalledVersions()
        val installed: String? = installedFor(info)
        if (download && installed != null) {
            showDialog(
                ComponentNames.displayName(this, info),
                versionTextFor(info) + "\n\n" + getString(
                    R.string.ui_already_installed_use_update,
                    installed
                )
            )
            return
        }
        if (!download && installed == null) {
            showDialog(
                ComponentNames.displayName(this, info),
                versionTextFor(info) + "\n\n" + getString(
                    R.string.ui_not_downloaded_use_download
                )
            )
            return
        }
        if (mIncompatibleIds.contains(info.id)) {
            showNoInstallDialog(info)
            return
        }
        if (!UpdateManifest.isPublicKeyConfigured()) {
            AppLog.result(
                "Actualizaciones: instalación de "
                        + info.id + " bloqueada sin clave de firma"
            )
            showDialog(
                getString(R.string.ui_install_blocked_title),
                getString(R.string.ui_install_blocked_no_key)
            )
            return
        }
        val pending: Update? = mPendingUpdates[info.id]
        if (pending != null && !mChecking) {
            startInstall(info, pending, download)
            return
        }
        // Sin Update en memoria (pantalla reabierta, manifiesto
        // aún no cargado o comprobación en curso): se comprueba
        // de verdad y al llegar el resultado se descarga este
        // componente, porque Dujani ya lo pidió. Si el
        // manifiesto no carga o no lo ofrece, el diálogo dice
        // el motivo concreto de esa comprobación.
        mInstallAfterCheckId = info.id
        mInstallAfterCheckDownload = download
        Toast.makeText(
            this,
            "Comprobando y "
                    + (if (download) "descargando "
            else "actualizando ")
                    + ComponentNames.displayName(this, info)
                    + "…",
            Toast.LENGTH_SHORT
        ).show()
        if (!mChecking)
            startCheck()
    }

    private fun installedFor(info: ComponentRegistry.Info): String? {
        return mInstalled[info.id]
    }

    /**
     * Por qué no se instaló, con datos reales: no compatible y
     * su motivo, manifiesto que no cargó (con la causa), no
     * ofrecido en el manifiesto, o ya al día.
     */
    private fun showNoInstallDialog(info: ComponentRegistry.Info) {
        val message =
            StringBuilder(versionTextFor(info))
        val reason: String? = mReasonById[info.id]
        if (mIncompatibleIds.contains(info.id)) {
            message.append("\n\n")
                .append(getString(R.string.ui_not_compatible))
            if (reason != null)
                message.append("\n\n").append(reason)
        } else if (mStatus != null) {
            message.append("\n\n").append(
                getString(
                    R.string.ui_install_blocked_no_manifest
                )
            )
                .append("\n\n").append(mStatus)
        } else if (!mOfferedById.containsKey(info.id)
            && hasSignedManifest()
        ) {
            message.append("\n\n")
                .append(getString(R.string.ui_not_in_manifest))
        } else {
            message.append("\n\n").append(
                getString(
                    R.string.ui_up_to_date_component
                )
            )
        }
        AppLog.result(
            "Actualizaciones: no se instala " + info.id
                    + ": " + message.toString().replace('\n', ' ')
        )
        showDialog(
            ComponentNames.displayName(this, info),
            message.toString()
        )
    }

    /** Descarga e instala de verdad, con progreso 0-100. */
    private fun startInstall(
        info: ComponentRegistry.Info,
        pending: Update, download: Boolean
    ) {
        AppLog.log(
            "ACTUALIZACIONES", "Descargando e "
                    + "instalando " + info.id + " " + pending.version
        )
        mInstalling = true
        mInstallingDownload = download
        mInstallingId = info.id
        mInstallPercent = 0
        mInstallPhase = "Descargando"
        UpdateFlow.startDownload(this, pending)
        Toast.makeText(
            this,
            "Descargando "
                    + ComponentNames.displayName(this, info)
                    + " " + pending.version + "…",
            Toast.LENGTH_SHORT
        ).show()
        uiTick++
    }

    private fun versionTextFor(info: ComponentRegistry.Info): String {
        return versionText(info)
    }

    private fun onChangesClicked(info: ComponentRegistry.Info) {
        AppLog.button(
            "Actualizaciones: Cambios de "
                    + ComponentNames.displayName(this, info)
                    + " (" + info.id + ")"
        )
        val message = StringBuilder(versionText(info))
        val detail: String? = mDetailById[info.id]
        message.append("\n\n").append(
            detail ?: mStatus
            ?: getString(R.string.ui_no_manifest)
        )
        val changelog: String? = mChangelogs[info.id]
        message.append("\n\n").append(
            changelog
                ?: getString(R.string.ui_no_changelog)
        )
        if (!info.consumable)
            message.append("\n\n")
                .append(getString(R.string.ui_not_consumable))
        showDialog(
            ComponentNames.displayName(this, info),
            message.toString()
        )
    }

    companion object {
        /** Componentes principales primero, como en la imagen. */
        // Todo lo del registro está en el manifiesto firmado
        // core-v2.0.1 y se consume: ninguna tarjeta muerta que ocultar.
        private val PRIORITY_IDS: Array<String> = arrayOf(
            "apk", "core", "nmap", "ruby", "msf"
        )

        private fun componentIdOf(update: Update): String? {
            return UpdateFlow.componentIdOf(update)
        }

        /** Versión ofrecida según la línea real del resumen, o null. */
        private fun offeredVersion(detail: String?): String? {
            if (detail == null)
                return null
            val arrow = detail.indexOf(" -> ")
            if (arrow < 0)
                return null
            var offered = detail.substring(arrow + 4).trim()
            val reason = offered.indexOf(" (")
            if (reason >= 0)
                offered = offered.substring(0, reason).trim()
            return if (offered.isNotEmpty()) offered else null
        }
    }
}
