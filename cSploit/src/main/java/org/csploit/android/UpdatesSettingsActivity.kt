package org.csploit.android

import android.content.Context
import android.content.DialogInterface
import android.content.Intent
import android.content.IntentFilter
import android.content.SharedPreferences
import android.os.Bundle
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.ActionBar
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import org.csploit.android.core.AppLog
import org.csploit.android.core.ManagedReceiver
import org.csploit.android.core.System
import org.csploit.android.gui.BottomNav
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
 */
class UpdatesSettingsActivity : AppCompatActivity() {

    private var mBannerTitle: TextView? = null
    private var mBannerSubtitle: TextView? = null
    private var mReviewButton: TextView? = null
    private var mComponentsContainer: LinearLayout? = null

    private val mHolderList: MutableList<Holder> = ArrayList()

    // Estado real recibido del comprobador en esta sesión.
    private var mCompatibleSummary: String? = null
    private var mIncompatibleSummary: String? = null
    private var mStatus: String? = null
    private var mPendingUpdate: Update? = null

    // Todos los compatibles instalables por id (no solo el
    // primero): el botón de cada tarjeta instala el suyo.
    private val mPendingUpdates: MutableMap<String, Update> =
        HashMap()
    private var mChecking: Boolean = false
    private var mInstalling: Boolean = false

    // Componente que Dujani ya pidió actualizar pero cuyo Update
    // aún no estaba en memoria (pantalla reabierta): al llegar la
    // comprobación se descarga ese, sin exigir un segundo toque.
    // Sin este toque previo nunca se descarga nada al abrir.
    private var mInstallAfterCheckId: String? = null

    // true = pulsó Descargar (instalar si no está), false =
    // pulsó Actualizar (solo si hay versión más nueva).
    private var mInstallAfterCheckDownload: Boolean = false
    private var mInstallingDownload: Boolean = false
    private var mInstallingId: String? = null
    private var mInstallPercent: Int = 0
    private var mInstallPhase: String? = null
    private var mHasResult: Boolean = false
    private val mCompatibleIds: MutableSet<String> = HashSet()
    private val mIncompatibleIds: MutableSet<String> = HashSet()
    private val mDetailById: MutableMap<String, String> =
        HashMap()
    private val mReasonById: MutableMap<String, String> =
        HashMap()
    private var mChangelogs: MutableMap<String, String> =
        HashMap()

    // Versión disponible por id del último manifiesto firmado
    // verificado (también si ya está instalada/al día).
    private var mOfferedById: Map<String, String> =
        HashMap()

    private val mReceiver: UpdateReceiver = UpdateReceiver()

    private class Holder {
        lateinit var card: View
        lateinit var info: ComponentRegistry.Info
        var installed: String? = null
        lateinit var icon: ImageView
        lateinit var version: TextView
        lateinit var chip: View
        lateinit var chipIcon: ImageView
        lateinit var chipText: TextView
        lateinit var downloadButton: TextView
        lateinit var updateButton: TextView
        lateinit var changesButton: TextView
        lateinit var progress: ProgressBar
        lateinit var reason: TextView
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val themePrefs: SharedPreferences =
            getSharedPreferences("THEME", 0)
        if (themePrefs.getBoolean("isDark", true))
            setTheme(R.style.DarkTheme)
        else
            setTheme(R.style.AppTheme)
        setContentView(R.layout.updates_settings)
        // Barra inferior también en Actualizaciones: el botón
        // central escanea la red en Dispositivos.
        BottomNav.setup(
            this, findViewById(R.id.updatesRoot),
            BottomNav.SETTINGS, null
        )

        val actionBar: ActionBar? = supportActionBar
        if (actionBar != null) {
            actionBar.setTitle(R.string.ui_updates_settings)
            actionBar.setSubtitle(R.string.ui_keep_updated)
            actionBar.setDisplayHomeAsUpEnabled(true)
            actionBar.setDisplayShowHomeEnabled(true)
        }

        mBannerTitle = findViewById(R.id.usBannerTitle)
        mBannerSubtitle = findViewById(R.id.usBannerSubtitle)
        mReviewButton = findViewById(R.id.usReviewButton)
        mComponentsContainer = findViewById(
            R.id.usComponentsContainer
        )
        mReviewButton!!.setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    AppLog.button("Actualizaciones: Revisar ahora")
                    startCheck()
                }
            }
        )
        findViewById<View>(R.id.usHistoryButton).setOnClickListener(
            object : View.OnClickListener {
                override fun onClick(v: View) {
                    AppLog.button(
                        "Actualizaciones: Ver historial"
                    )
                    showHistory()
                }
            }
        )

        AppLog.navigation("Actualizaciones abierta")
        loadPersistedState()
        buildComponentCards()
        applyState()
        refreshBanner()
        refreshComponents()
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
        refreshBanner()
        refreshComponents()
    }

    override fun onDestroy() {
        mReceiver.unregister()
        super.onDestroy()
    }

    override fun onCreateOptionsMenu(menu: Menu): Boolean {
        // Engranaje de la imagen: abre los ajustes completos reales.
        val item: MenuItem = menu.add(
            Menu.NONE, Menu.FIRST, Menu.NONE,
            R.string.ui_all_settings
        )
        item.setIcon(R.drawable.ic_hex_settings)
        item.setShowAsAction(MenuItem.SHOW_AS_ACTION_ALWAYS)
        return true
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        if (item.itemId == Menu.FIRST) {
            startActivity(Intent(this, SettingsActivity::class.java))
            return true
        }
        return super.onOptionsItemSelected(item)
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
        refreshBanner()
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
                    refreshBanner()
                    refreshComponents()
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
                    refreshBanner()
                    refreshComponents()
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
                // Solo banner y tarjeta en curso: refrescar
                // todas las tarjetas en cada porcentaje hacía
                // parpadear la pantalla.
                refreshBanner()
                for (holder in mHolderList) {
                    if (holder.info.id == mInstallingId) {
                        (if (mInstallingDownload)
                            holder.downloadButton
                        else
                            holder.updateButton).text =
                            (mInstallPhase ?: "Descargando") +
                                    "… " + mInstallPercent +
                                    "%"
                        holder.progress.visibility =
                            View.VISIBLE
                        holder.progress.progress =
                            mInstallPercent
                    }
                }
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
                    AlertDialog.Builder(
                        this@UpdatesSettingsActivity
                    )
                        .setTitle("No se pudo actualizar")
                        .setMessage(
                            detail ?: getString(
                                R.string.error_occured
                            )
                        )
                        .setPositiveButton(
                            if (retry != null) "Reintentar"
                            else "Aceptar",
                            if (retry != null)
                                object :
                                    DialogInterface.OnClickListener {
                                    override fun onClick(
                                        dialog: DialogInterface,
                                        which: Int
                                    ) {
                                        val id: String? =
                                            componentIdOf(retry)
                                        val info: ComponentRegistry.Info? =
                                            ComponentRegistry.get(id)
                                        if (info != null)
                                            startInstall(
                                                info,
                                                retry,
                                                mInstallingDownload
                                            )
                                    }
                                } else null
                        )
                        .setNegativeButton(
                            if (retry != null) "Cancelar" else null,
                            null
                        )
                        .show()
                }
            } else {
                return
            }
            applyState()
            refreshBanner()
            refreshComponents()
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

    private fun refreshBanner() {
        if (mBannerTitle == null)
            return
        mBannerSubtitle!!.text = lastCheckText()
        if (mInstalling)
            mBannerTitle!!.text = (mInstallPhase ?: "Descargando") +
                    (if (mInstallingId != null)
                        " " + mInstallingId else "") +
                    "… " + mInstallPercent + "%"
        else if (mChecking)
            mBannerTitle!!.setText(R.string.ui_checking)
        else if (mCompatibleIds.isNotEmpty())
            mBannerTitle!!.text = getString(
                R.string.ui_updates_available,
                mCompatibleIds.size
            )
        else if (mIncompatibleIds.isNotEmpty())
            mBannerTitle!!.setText(R.string.ui_not_compatible)
        else if (mStatus != null)
            mBannerTitle!!.setText(
                if (UpdateManifest
                        .isPublicKeyConfigured()
                )
                    R.string.ui_no_manifest
                else
                    R.string.ui_no_signing_key
            )
        else if (mHasResult)
            mBannerTitle!!.setText(R.string.ui_up_to_date)
        else
            // Aún no se ha comprobado: no se afirma que falte el
            // manifiesto ni que todo esté actualizado.
            mBannerTitle!!.setText(R.string.ui_not_checked_yet)
        val reviewEnabled = !mChecking && !mInstalling
        mReviewButton!!.isEnabled = reviewEnabled
        mReviewButton!!.alpha = if (reviewEnabled) 1f else 0.5f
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
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setPositiveButton(android.R.string.ok, null)
            .show()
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
        val installed: Map<String, String> = readInstalledVersions()
        val ordered: MutableList<ComponentRegistry.Info> =
            ArrayList()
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

        val inflater: LayoutInflater = LayoutInflater.from(this)
        for (info in ordered) {
            val card: View = inflater.inflate(
                R.layout.component_card_ui,
                mComponentsContainer, false
            )
            val holder = Holder()
            holder.card = card
            holder.info = info
            holder.installed = installed[info.id]
            holder.icon = card.findViewById(
                R.id.usComponentIcon
            )
            holder.version = card.findViewById(
                R.id.usComponentVersion
            )
            holder.chip = card.findViewById(R.id.usComponentChip)
            holder.chipIcon = card.findViewById(
                R.id.usComponentChipIcon
            )
            holder.chipText = card.findViewById(
                R.id.usComponentChipText
            )
            holder.downloadButton = card.findViewById(
                R.id.usComponentDownloadButton
            )
            holder.updateButton = card.findViewById(
                R.id.usComponentUpdateButton
            )
            holder.changesButton = card.findViewById(
                R.id.usComponentChangesButton
            )
            holder.reason = card.findViewById(
                R.id.usComponentReason
            )
            holder.progress = card.findViewById(
                R.id.usComponentProgress
            )
            card.findViewById<TextView>(R.id.usComponentName)
                .text = ComponentNames.displayName(this, info)
            styleComponentIcon(holder)
            holder.downloadButton.setOnClickListener(
                object : View.OnClickListener {
                    override fun onClick(v: View) {
                        onInstallClicked(info, true)
                    }
                }
            )
            holder.updateButton.setOnClickListener(
                object : View.OnClickListener {
                    override fun onClick(v: View) {
                        onInstallClicked(info, false)
                    }
                }
            )
            holder.changesButton.setOnClickListener(
                object : View.OnClickListener {
                    override fun onClick(v: View) {
                        onChangesClicked(holder)
                    }
                }
            )
            mHolderList.add(holder)
            mComponentsContainer!!.addView(card)
        }
    }

    private fun refreshInstalledVersions() {
        val installed: Map<String, String> = readInstalledVersions()
        for (holder in mHolderList)
            holder.installed = installed[holder.info.id]
    }

    private fun styleComponentIcon(holder: Holder) {
        val icon: Int
        icon = when (holder.info.kind) {
            ComponentRegistry.Kind.APK,
            ComponentRegistry.Kind.CORE ->
                R.drawable.ic_csploit_logo
            ComponentRegistry.Kind.DAEMON,
            ComponentRegistry.Kind.CLIENT ->
                R.drawable.ic_hex_shield
            ComponentRegistry.Kind.HANDLER ->
                R.drawable.ic_hex_puzzle
            ComponentRegistry.Kind.RUNTIME ->
                R.drawable.ic_hex_updates
            ComponentRegistry.Kind.DATA_SOURCE,
            ComponentRegistry.Kind.LIBRARY ->
                R.drawable.ic_hex_database
            ComponentRegistry.Kind.TOOL ->
                R.drawable.ic_hex_puzzle
            else ->
                R.drawable.ic_hex_puzzle
        }
        // Contorno hexagonal del propio icono, fondo transparente.
        holder.icon.setBackgroundResource(0)
        holder.icon.setImageResource(icon)
        holder.icon.setColorFilter(null)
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

    private fun refreshComponents() {
        for (holder in mHolderList) {
            // Sin tarjetas muertas: todo lo registrado es
            // consumible y está en el manifiesto firmado; el
            // guard de no consumible queda por si el registro
            // creciera con algo aún no aplicable.
            val hidden = !holder.info.consumable
            holder.card.visibility = if (hidden)
                View.GONE else View.VISIBLE
            if (hidden)
                continue
            val compatible =
                mCompatibleIds.contains(holder.info.id)
            val incompatible = !compatible
                    && mIncompatibleIds.contains(holder.info.id)

            if (compatible || incompatible) {
                holder.chip.visibility = View.VISIBLE
                holder.chip.setBackgroundResource(
                    if (compatible)
                        R.drawable.bg_chip_online_ui
                    else
                        R.drawable.bg_chip_amber_ui
                )
                holder.chipIcon.setImageResource(
                    if (compatible)
                        R.drawable.ic_hex_check
                    else
                        R.drawable.ic_hex_warning
                )
                val chipColor = ContextCompat.getColor(
                    this, if (compatible)
                        R.color.md_primary_dark else R.color.md_warning
                )
                holder.chipIcon.setColorFilter(null)
                holder.chipText.setTextColor(chipColor)
                holder.chipText.setText(
                    if (compatible)
                        R.string.ui_compatible
                    else
                        R.string.ui_not_compatible
                )
            } else {
                holder.chip.visibility = View.GONE
            }

            val installingThis = mInstalling
                    && holder.info.id == mInstallingId
            // Los tres botones juntos y SIEMPRE visibles en
            // cada tarjeta: Descargar, Actualizar y Ver
            // cambios. Nunca solo «Ver cambios» (antes
            // Actualizar se ocultaba si el componente no salía
            // compatible y la tarjeta quedaba muerta).
            holder.downloadButton.visibility = View.VISIBLE
            holder.updateButton.visibility = View.VISIBLE
            holder.changesButton.visibility = View.VISIBLE
            // Durante la comprobación siguen pulsables: el
            // toque se encola y se instala al llegar el
            // manifiesto. Solo se bloquean instalando otro.
            val installEnabled = !mInstalling
                    || installingThis
            holder.downloadButton.isEnabled = installEnabled
            holder.downloadButton.alpha =
                if (installEnabled) 1f else 0.5f
            holder.updateButton.isEnabled = installEnabled
            holder.updateButton.alpha =
                if (installEnabled) 1f else 0.5f
            holder.changesButton.isEnabled = true
            holder.changesButton.alpha = 1f
            holder.downloadButton.setText(R.string.ui_download)
            holder.updateButton.setText(R.string.ui_update)
            holder.changesButton.setText(R.string.ui_view_changes)
            if (installingThis) {
                (if (mInstallingDownload) holder.downloadButton
                else holder.updateButton).text =
                    (mInstallPhase ?: "Descargando") +
                            "… " + mInstallPercent + "%"
                holder.progress.visibility = View.VISIBLE
                holder.progress.progress = mInstallPercent
            } else {
                holder.progress.visibility = View.GONE
            }

            var reason: String? = if (incompatible)
                mReasonById[holder.info.id] else null
            if (reason == null && !holder.info.consumable)
                // Explícito en la tarjeta: activarlo no cambiaría
                // la ejecución todavía.
                reason = getString(R.string.ui_not_consumable)
            if (reason != null && reason.isNotEmpty()) {
                holder.reason.text = reason
                holder.reason.visibility = View.VISIBLE
            } else {
                holder.reason.visibility = View.GONE
            }

            holder.version.text = versionText(holder)
        }
    }

    private fun versionText(holder: Holder): String {
        // Estado real desde disco (InstalledVersions) y versión
        // disponible del manifiesto firmado: nunca «Instalada:
        // Desconocido». Sin versión en disco es «No descargado»
        // (con la disponible si el manifiesto la trae); con
        // versión en disco, la real y la disponible.
        var offered: String? = mOfferedById[holder.info.id]
        if (offered == null)
            offered = offeredVersion(
                mDetailById[holder.info.id]
            )
        if (holder.installed == null) {
            var text = getString(R.string.ui_not_downloaded)
            if (offered != null)
                text = text + " · " + getString(
                    R.string.ui_available_version, offered
                )
            return text
        }
        var text = getString(
            R.string.ui_installed_version,
            holder.installed
        )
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
        for (holder in mHolderList)
            if (holder.info.id == info.id)
                return holder.installed
        return null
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
        refreshBanner()
        refreshComponents()
    }

    private fun versionTextFor(info: ComponentRegistry.Info): String {
        for (holder in mHolderList)
            if (holder.info.id == info.id)
                return versionText(holder)
        return getString(R.string.ui_not_downloaded)
    }

    private fun onChangesClicked(holder: Holder) {
        AppLog.button(
            "Actualizaciones: Cambios de "
                    + ComponentNames.displayName(this, holder.info)
                    + " (" + holder.info.id + ")"
        )
        val message = StringBuilder(versionText(holder))
        val detail: String? = mDetailById[holder.info.id]
        message.append("\n\n").append(
            detail ?: mStatus
            ?: getString(R.string.ui_no_manifest)
        )
        val changelog: String? = mChangelogs[holder.info.id]
        message.append("\n\n").append(
            changelog
                ?: getString(R.string.ui_no_changelog)
        )
        if (!holder.info.consumable)
            message.append("\n\n")
                .append(getString(R.string.ui_not_consumable))
        showDialog(
            ComponentNames.displayName(this, holder.info),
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
