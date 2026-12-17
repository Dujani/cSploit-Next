package org.csploit.android;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.LayoutInflater;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.text.Editable;
import android.text.TextWatcher;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.app.ActionBar;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;
import androidx.fragment.app.FragmentActivity;

import org.csploit.android.core.ActivityLog;
import org.csploit.android.core.AppLog;
import org.csploit.android.core.ChildManager;
import org.csploit.android.core.Plugin;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.System;
import org.csploit.android.gui.ActivityChartView;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.dialogs.FinishDialog;
import org.csploit.android.net.DeviceState;
import org.csploit.android.net.Target;
import org.csploit.android.plugins.PortScanner;
import org.csploit.android.tools.CoreToolCatalog;
import org.csploit.android.update.InstalledVersions;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.text.DateFormat;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pantalla 02: detalle del dispositivo y módulos.
 *
 * Todos los datos mostrados son reales: estado de conexión, IP,
 * fabricante y MAC del objetivo, tipo/sistema solo cuando se conocen
 * (router por puerta de enlace, tipo y SO detectados por el
 * Inspector), latencia medida en segundo plano, puertos abiertos
 * detectados y último escaneo lanzado desde esta pantalla.
 *
 * La lista muestra primero los seis módulos de la imagen de
 * referencia, en su orden y con sus nombres (Escaneo de puertos,
 * Fingerprint, Vulnerabilidades, Consola remota, Descubrir
 * servicios y MitM), cableados a módulos reales; el resto de
 * módulos reales sigue en «Ver todos» de Herramientas (todos).
 * Sin pestaña Resumen: solo Servicios y Herramientas.
 * No hay interruptores decorativos: Consola remota (sesiones de
 * Metasploit) y MitM (sesión de spoofing interna de su actividad)
 * no exponen un estado activo comprobable desde esta pantalla ni
 * una acción segura de encendido sin configurar, así que ambas
 * tarjetas llevan chevron como las demás.
 */
public class ActionFragment extends Fragment {

    private static final int TAB_SERVICES = 0;
    private static final int TAB_TOOLS = 1;

    /** Módulos de la imagen; «Ver todos» muestra TODOS. */
    private static final int INITIAL_MODULES = 6;
    private boolean mShowAllModules = true; // TODOS por defecto

    private ArrayList<Plugin> mAvailable = null;
    /** Buscador/filtro del catálogo Core (imagen 04). */
    private String mCatalogQuery = "";
    private CoreToolCatalog.Filter mCatalogFilter =
            CoreToolCatalog.Filter.TODOS;
    /** Caché por construcción de rejilla (se limpia en buildGrids). */
    private Map<String, String> mInstalledVersionsCache = null;
    private ArrayList<ModuleEntry> mEntries = null;

    /**
     * Una fila de la lista. La lista de entradas es extensible:
     * para añadir tarjetas nuevas (p. ej. «Depuración inalámbrica» y
     * «Conexión USB» de otro bloque) basta añadir su ModuleEntry en
     * buildModuleEntries() tras los seis de la imagen y los módulos
     * restantes; la lista, «Ver todos» y Herramientas las recogen
     * sin más cambios. titleRes/descriptionRes a 0 usan el nombre y
     * la descripción propios del plugin.
     */
    /** Tarjetas sin plugin (bloque G): abren AdbToolsActivity. */
    static final int ACTION_NONE = 0;
    static final int ACTION_WIRELESS_DEBUG = 1;
    static final int ACTION_USB = 2;
    static final int ACTION_AI = 3;
    static final int ACTION_TERMINAL = 4;

    static final class ModuleEntry {
        final Plugin plugin;
        final int action;
        final int titleRes;
        final int descriptionRes;
        final int iconRes;
        final int tintColorRes;
        /** Puertos preset de PortScanner, o null para el escaneo normal. */
        final String presetPorts;
        /** Mostrar hallazgos reales del objetivo si constan. */
        final boolean findingsBadge;
        /** Herramienta del core (catálogo), o null si es módulo. */
        final CoreToolCatalog.Entry coreTool;

        ModuleEntry(Plugin plugin, int titleRes, int descriptionRes,
                    int iconRes, int tintColorRes, String presetPorts,
                    boolean findingsBadge) {
            this(plugin, titleRes, descriptionRes, iconRes,
                    tintColorRes, presetPorts, findingsBadge,
                    ACTION_NONE);
        }

        ModuleEntry(Plugin plugin, int titleRes, int descriptionRes,
                    int iconRes, int tintColorRes, String presetPorts,
                    boolean findingsBadge, int action) {
            this.plugin = plugin;
            this.coreTool = null;
            this.action = action;
            this.titleRes = titleRes;
            this.descriptionRes = descriptionRes;
            this.iconRes = iconRes;
            this.tintColorRes = tintColorRes;
            this.presetPorts = presetPorts;
            this.findingsBadge = findingsBadge;
        }

        ModuleEntry(Plugin plugin) {
            this(plugin, 0, 0, 0, 0, null, false);
        }

        ModuleEntry(CoreToolCatalog.Entry coreTool, Plugin plugin) {
            this.plugin = plugin;
            this.coreTool = coreTool;
            this.action = ACTION_NONE;
            this.titleRes = 0;
            this.descriptionRes = 0;
            this.iconRes = 0;
            this.tintColorRes = 0;
            this.presetPorts = null;
            this.findingsBadge = false;
        }
    }

    /**
     * Puertos TCP de «Descubrir servicios»: FTP, SSH, Telnet,
     * SMTP, DNS, HTTP, POP3, NetBIOS/SMB, IMAP, HTTPS, SMB,
     * MySQL, RDP, VNC y HTTP alternativo. Cada abierto se
     * confirma con su banner real sin root.
     */
    private static final String DISCOVER_SERVICES_PORTS =
            "21,22,23,25,53,80,110,139,143,443,445,3306,3389,"
            + "5900,8080";
    private Target mTarget;
    private View mRoot;
    private boolean mLatencyMeasured = false;
    private String mTypeLabel = null;
    private String mSystemLabel = null;

    @Nullable
    @Override
    public View onCreateView(LayoutInflater inflater, ViewGroup container,
                             Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setHasOptionsMenu(true);
        return inflater.inflate(R.layout.actions_layout, container, false);
    }

    @Override
    public void onViewCreated(final View v, Bundle savedInstanceState) {
        super.onViewCreated(v, savedInstanceState);
        mRoot = v;

        final FragmentActivity activity = getActivity();
        if (activity == null)
            return;

        SharedPreferences themePrefs = activity.getSharedPreferences("THEME", 0);
        if (themePrefs.getBoolean("isDark", true)) {
            activity.setTheme(R.style.DarkTheme);
            v.setBackgroundColor(ContextCompat.getColor(activity,
                    R.color.background_window_dark));
        } else {
            activity.setTheme(R.style.AppTheme);
            v.setBackgroundColor(ContextCompat.getColor(activity,
                    R.color.background_window));
        }

        activity.setTitle(R.string.ui_device_detail);
        if (activity instanceof AppCompatActivity) {
            ActionBar actionBar = ((AppCompatActivity) activity).getSupportActionBar();
            if (actionBar != null) {
                actionBar.setTitle(R.string.ui_device_detail);
                actionBar.setDisplayHomeAsUpEnabled(true);
            }
        }

        // Botón central: escaneo de red en Dispositivos, no el
        // escáner de puertos (ese queda en su tarjeta).
        BottomNav.setup(activity, v, BottomNav.TOOLS, null);

        mTarget = System.getCurrentTarget();
        if (mTarget == null) {
            new FinishDialog(getString(R.string.warning),
                    getString(R.string.something_went_wrong), activity).show();
            return;
        }

        // TODOS los módulos registrados (plugins/*: RouterPwn,
        // Traceroute, PortScanner, Inspector, ExploitFinder,
        // LoginCracker, Sessions, MITM y PacketForger), sin
        // filtrar por objetivo: el que no aplique a este objetivo
        // o requiera root/core se muestra con su motivo real.
        mAvailable = new ArrayList<Plugin>(System.getPlugins());
        mEntries = buildModuleEntries();
        setupCatalogPanel();
        buildGrids();

        v.findViewById(R.id.tabServices).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                selectTab(TAB_SERVICES);
            }
        });
        v.findViewById(R.id.tabTools).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                selectTab(TAB_TOOLS);
            }
        });
        v.findViewById(R.id.viewAllModules).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                // Ver todos: TODOS los módulos en la cuadrícula;
                // Ver menos vuelve a los seis de la imagen.
                mShowAllModules = !mShowAllModules;
                ((TextView) view).setText(mShowAllModules
                        ? R.string.ui_view_less
                        : R.string.ui_view_all);
                buildGrids();
            }
        });
        // Acciones rápidas de la imagen: Escanear ahora (escáner
        // de puertos real de este objetivo) y Exportar informe.
        // El botón central sigue escaneando la red.
        View.OnClickListener exportListener = new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                exportReport();
            }
        };
        v.findViewById(R.id.toolsExportReportButton)
                .setOnClickListener(exportListener);
        // El chevron del registro abre el detalle real de eventos.
        View.OnClickListener activityListener = new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                showActivityDetail();
            }
        };
        v.findViewById(R.id.toolsActivityLogCard)
                .setOnClickListener(activityListener);

        v.findViewById(R.id.scanNowButton)
                .setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View view) {
                        Plugin scanner = findPlugin("PortScanner");
                        String blocked = scanner == null ? null
                                : blockedReason(
                                new ModuleEntry(scanner));
                        if (blocked != null) {
                            openBlockedModuleDetail(
                                    new ModuleEntry(scanner),
                                    blocked);
                            return;
                        }
                        if (scanner == null) {
                            Toast.makeText(getActivity(),
                                    R.string.something_went_wrong,
                                    Toast.LENGTH_SHORT).show();
                            return;
                        }
                        launchPlugin(scanner, null, true, null,
                                R.string.ui_module_port_scan);
                    }
                });

        // Como la imagen central: Herramientas (módulos) primero
        // a la vista; Servicios queda en su pestaña.
        selectTab(TAB_TOOLS);
        refreshDynamic();
        measureLatency();
    }

    @Override
    public void onResume() {
        super.onResume();
        // Al volver de un módulo (escaneo de puertos, Inspector) los
        // puertos, el sistema detectado y el registro pueden haber
        // cambiado: se refrescan con los datos actuales del objetivo.
        if (mRoot != null && mTarget != null) {
            refreshDynamic();
            // Al volver de Vulnerabilidades, el conteo de hallazgos
            // de su tarjeta debe reflejar lo encontrado de verdad.
            buildGrids();
        }
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            Activity activity = getActivity();
            if (activity != null)
                activity.onBackPressed();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    public void onBackPressed() {
        Activity activity = getActivity();
        if (activity == null)
            return;
        activity.finish();
        activity.overridePendingTransition(R.anim.fadeout, R.anim.fadein);
    }

    // ------------------------------------------------------------------
    // Cabecera, servicios y registro (datos reales del objetivo)
    // ------------------------------------------------------------------

    private void refreshDynamic() {
        if (mRoot == null || mTarget == null || getActivity() == null)
            return;

        TextView name = (TextView) mRoot.findViewById(R.id.detailName);
        TextView status = (TextView) mRoot.findViewById(R.id.detailStatus);
        TextView address = (TextView) mRoot.findViewById(R.id.detailAddress);
        TextView vendorMac = (TextView) mRoot.findViewById(R.id.detailVendorMac);
        TextView type = (TextView) mRoot.findViewById(R.id.detailType);
        TextView system = (TextView) mRoot.findViewById(R.id.detailSystem);
        ImageView icon = (ImageView) mRoot.findViewById(R.id.detailIcon);

        name.setText(mTarget.toString());
        address.setText(mTarget.getDisplayAddress());

        if (mTarget.getType() == Target.Type.REMOTE) {
            // Remoto: no se comprueba si esta en linea.
            status.setText(R.string.ui_remote);
            status.setBackgroundResource(R.drawable.bg_chip_ui);
            status.setTextColor(ContextCompat.getColor(getActivity(),
                    R.color.md_secondary_dark));
        } else if (mTarget.isConnected()) {
            status.setText(R.string.ui_online);
            status.setBackgroundResource(R.drawable.bg_chip_online_ui);
            status.setTextColor(ContextCompat.getColor(getActivity(),
                    R.color.md_primary_dark));
        } else {
            status.setText(R.string.ui_offline);
            status.setBackgroundResource(R.drawable.bg_chip_ui);
            status.setTextColor(resolveAttrColor(android.R.attr.textColorSecondary,
                    R.color.gray_text));
        }

        String vendorMacText = vendorMacText();
        if (vendorMacText == null || vendorMacText.isEmpty()) {
            vendorMac.setVisibility(View.GONE);
        } else {
            vendorMac.setVisibility(View.VISIBLE);
            vendorMac.setText(vendorMacText);
        }

        mTypeLabel = typeLabel();
        type.setText(mTypeLabel);
        // Tarjeta de dispositivo como la imagen: glifo dentro de
        // cuadrado redondeado de color según el tipo.
        icon.setImageResource(typeGlyph());
        icon.setBackgroundResource(typeBackground());
        icon.setColorFilter(null);
        icon.setPadding(dp(14), dp(14), dp(14), dp(14));

        String os = mTarget.getDeviceOS();
        mSystemLabel = (os != null && !os.trim().isEmpty())
                ? os.trim() : getString(R.string.ui_unknown);
        system.setText(mSystemLabel);

        buildServices();
        refreshActivityLog();
    }

    /** Fabricante y MAC reales, o descripción real si no hay MAC. */
    private String vendorMacText() {
        if (mTarget.getType() == Target.Type.ENDPOINT
                && mTarget.getEndpoint() != null) {
            String vendor = System.getMacVendor(mTarget.getEndpoint().getHardware());
            String mac = mTarget.getEndpoint().getHardwareAsString();
            boolean hasVendor = vendor != null && !vendor.trim().isEmpty();
            boolean hasMac = mac != null && !mac.isEmpty();
            if (hasVendor && hasMac)
                return vendor.trim() + " · " + mac;
            if (hasVendor)
                return vendor.trim();
            if (hasMac)
                return mac;
            return null;
        }
        String description = mTarget.getDescription();
        if (description == null || description.trim().isEmpty()
                || description.trim().equals(mTarget.getDisplayAddress()))
            return null;
        return description.trim();
    }

    private String deviceTypeLower() {
        String deviceType = mTarget.getDeviceType();
        return deviceType == null ? "" : deviceType.toLowerCase(Locale.US);
    }

    private String aliasLower() {
        return mTarget.hasAlias()
                ? mTarget.getAlias().toLowerCase(Locale.US) : "";
    }

    private String vendorLower() {
        if (mTarget.getType() != Target.Type.ENDPOINT
                || mTarget.getEndpoint() == null)
            return "";
        String vendor = System.getMacVendor(
                mTarget.getEndpoint().getHardware());
        return vendor == null ? "" : vendor.toLowerCase(Locale.US);
    }

    private static boolean containsAny(String haystack,
                                       String[] keywords) {
        for (String keyword : keywords)
            if (haystack.contains(keyword))
                return true;
        return false;
    }

    private boolean looksMobile() {
        String deviceType = deviceTypeLower();
        String os = mTarget.getDeviceOS();
        String osLower = os == null ? "" : os.toLowerCase(Locale.US);
        if (deviceType.contains("phone") || deviceType.contains("mobile")
                || deviceType.contains("smartphone")
                || deviceType.contains("tablet")
                || osLower.contains("android") || osLower.contains("ios")
                || osLower.contains("iphone"))
            return true;
        if (containsAny(aliasLower(), new String[]{"iphone", "ipad",
                "galaxy", "pixel", "redmi", "poco", "oneplus", "xperia",
                "android", "movil", "mobile", "phone", "telefono",
                "tablet"}))
            return true;
        return containsAny(vendorLower(), new String[]{"xiaomi",
                "redmi", "poco", "huawei", "honor", "oppo", "vivo",
                "realme", "oneplus", "motorola", "nokia", "zte",
                "alcatel", "infinix", "tecno", "nothing", "fairphone",
                "meizu", "wiko", "ulefone", "doogee", "cubot",
                "oukitel", "itel", "coolpad", "nubia", "iqoo",
                "samsung"});
    }

    private boolean looksTv() {
        String deviceType = deviceTypeLower();
        if (deviceType.contains("tv")
                || deviceType.contains("television"))
            return true;
        String[] tv = new String[]{"lg electronics", "vizio", "tcl",
                "hisense", "philips", "panasonic", "sharp", "toshiba",
                "roku", "bravia", "smart tv", "fire tv", "chromecast",
                "oled", "qled", " tv", "television", "android tv",
                "apple tv", "shield tv"};
        return containsAny(aliasLower(), tv)
                || containsAny(vendorLower(), tv);
    }

    private boolean looksRouter() {
        if (mTarget.isRouter())
            return true;
        String deviceType = deviceTypeLower();
        if (deviceType.contains("router")
                || deviceType.contains("gateway")
                || deviceType.contains("access point"))
            return true;
        if (containsAny(aliasLower(), new String[]{"router", "gateway",
                "puerta de enlace", "access point", "punto de acceso",
                "repetidor", "extender"}))
            return true;
        return containsAny(vendorLower(), new String[]{"ubiquiti",
                "mikrotik", "netgear", "tp-link", "tplink", "d-link",
                "linksys", "aruba", "ruckus", "zyxel", "fritz", "avm",
                "mercusys", "tenda", "edimax", "cudy", "gl.inet"});
    }

    private boolean looksComputer() {
        String[] computer = new String[]{"computer", "laptop",
                "desktop", "workstation", "notebook", "macbook",
                "imac", "thinkpad", "windows", "linux", "mac os",
                "macos", "ordenador", "computadora", "portatil", "pc-"};
        String os = mTarget.getDeviceOS();
        String osLower = os == null ? "" : os.toLowerCase(Locale.US);
        return containsAny(deviceTypeLower(), computer)
                || containsAny(osLower, computer)
                || containsAny(aliasLower(), computer);
    }

    private String typeLabel() {
        if (mTarget.getType() == Target.Type.REMOTE)
            return getString(R.string.ui_remote);
        if (mTarget.getType() == Target.Type.NETWORK)
            return getString(R.string.ui_my_local_network);
        if (looksRouter())
            return getString(R.string.ui_router);
        if (looksTv()) {
            String deviceType = mTarget.getDeviceType();
            return deviceType != null && !deviceType.trim().isEmpty()
                    ? deviceType.trim()
                    : getString(R.string.ui_equipment);
        }
        if (looksMobile())
            return getString(R.string.ui_mobile);
        if (looksComputer())
            return getString(R.string.ui_computer);
        // Sin evidencia suficiente no se inventa una computadora.
        return getString(R.string.ui_unknown);
    }

    private int typeIcon() {
        if (mTarget.getType() == Target.Type.REMOTE)
            return R.drawable.ic_hex_globe;
        if (mTarget.getType() == Target.Type.NETWORK)
            return R.drawable.ic_hex_wifi;
        if (looksRouter())
            return R.drawable.ic_hex_router;
        if (looksTv())
            return R.drawable.ic_hex_tv;
        if (looksMobile())
            return R.drawable.ic_hex_phone;
        if (looksComputer())
            return R.drawable.ic_hex_computer;
        return R.drawable.ic_ui_tools;
    }



    private int typeGlyph() {
        if (mTarget.getType() == Target.Type.REMOTE)
            return R.drawable.ic_ui_globe;
        if (mTarget.getType() == Target.Type.NETWORK)
            return R.drawable.ic_ui_wifi;
        if (looksRouter())
            return R.drawable.ic_ui_router;
        if (looksTv())
            return R.drawable.ic_ui_tv;
        if (looksMobile())
            return R.drawable.ic_ui_phone;
        if (looksComputer())
            return R.drawable.ic_ui_computer;
        return R.drawable.ic_ui_tools;
    }

    private int typeBackground() {
        if (looksTv())
            return R.drawable.bg_device_orange_ui;
        if (looksComputer()
                && mTarget.getType() != Target.Type.NETWORK)
            return R.drawable.bg_device_blue_ui;
        if (mTarget.getType() == Target.Type.REMOTE)
            return R.drawable.bg_device_purple_ui;
        return R.drawable.bg_device_green_ui;
    }

    /**
     * Latencia real: tiempo de respuesta de InetAddress.isReachable
     * medido en un hilo de fondo. Si no responde, se muestra
     * «Desconocido», nunca un valor de ejemplo.
     */
    private void measureLatency() {
        if (mLatencyMeasured || mTarget == null)
            return;
        mLatencyMeasured = true;
        final InetAddress address = mTarget.getAddress();
        final TextView latency = (TextView) mRoot.findViewById(R.id.detailLatency);
        if (address == null) {
            latency.setText(R.string.ui_unknown);
            return;
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                long measured = -1;
                try {
                    long start = java.lang.System.currentTimeMillis();
                    if (address.isReachable(2000))
                        measured = java.lang.System.currentTimeMillis() - start;
                } catch (Exception e) {
                    measured = -1;
                }
                final long result = measured;
                latency.post(new Runnable() {
                    @Override
                    public void run() {
                        if (!isAdded() || getActivity() == null)
                            return;
                        if (result >= 0) {
                            latency.setText(result + " ms");
                            latency.setTextColor(ContextCompat.getColor(
                                    getActivity(), R.color.md_primary_dark));
                        } else {
                            latency.setText(R.string.ui_unknown);
                        }
                    }
                });
            }
        }).start();
    }

    private List<Target.Port> sortedOpenPorts() {
        List<Target.Port> ports = new ArrayList<Target.Port>(mTarget.getOpenPorts());
        Collections.sort(ports, new Comparator<Target.Port>() {
            @Override
            public int compare(Target.Port a, Target.Port b) {
                if (a.getNumber() != b.getNumber())
                    return a.getNumber() - b.getNumber();
                return a.getProtocol().name().compareTo(b.getProtocol().name());
            }
        });
        return ports;
    }

    private void buildServices() {
        LinearLayout list = (LinearLayout) mRoot.findViewById(R.id.servicesList);
        TextView empty = (TextView) mRoot.findViewById(R.id.servicesEmpty);
        list.removeAllViews();

        List<Target.Port> ports = sortedOpenPorts();
        empty.setVisibility(ports.isEmpty() ? View.VISIBLE : View.GONE);
        if (ports.isEmpty())
            empty.setText(DeviceState.hasCompletedPortScan(mTarget)
                    ? R.string.ui_no_open_ports
                    : R.string.ui_not_scanned);

        for (Target.Port port : ports) {
            LinearLayout row = new LinearLayout(getActivity());
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setBackgroundResource(R.drawable.bg_card_ui);
            row.setPadding(dp(14), dp(12), dp(14), dp(12));
            LinearLayout.LayoutParams rowParams = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT);
            rowParams.bottomMargin = dp(10);
            row.setLayoutParams(rowParams);

            ImageView icon = new ImageView(getActivity());
            icon.setImageResource(R.drawable.ic_hex_service);
            icon.setBackgroundResource(0);
            icon.setColorFilter(null);
            icon.setPadding(dp(2), dp(2), dp(2), dp(2));
            icon.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            row.addView(icon, new LinearLayout.LayoutParams(dp(40), dp(40)));

            LinearLayout texts = new LinearLayout(getActivity());
            texts.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams textsParams = new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            textsParams.setMarginStart(dp(12));
            texts.setLayoutParams(textsParams);

            StringBuilder title = new StringBuilder();
            title.append(port.getNumber()).append('/')
                    .append(port.getProtocol().name().toLowerCase(Locale.US));
            if (port.haveService())
                title.append(" · ").append(port.getService().trim());
            TextView titleView = new TextView(getActivity());
            titleView.setText(title.toString());
            titleView.setTextSize(14);
            titleView.setTypeface(Typeface.DEFAULT_BOLD);
            titleView.setTextColor(resolveAttrColor(R.attr.colorOnSurface,
                    R.color.md_on_surface_dark));
            texts.addView(titleView);

            if (port.haveVersion()) {
                TextView versionView = new TextView(getActivity());
                versionView.setText(port.getVersion().trim());
                versionView.setTextSize(12);
                versionView.setTextColor(resolveAttrColor(
                        R.attr.colorOnSurfaceVariant, R.color.gray_text));
                LinearLayout.LayoutParams versionParams =
                        new LinearLayout.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT,
                                ViewGroup.LayoutParams.WRAP_CONTENT);
                versionParams.topMargin = dp(3);
                versionView.setLayoutParams(versionParams);
                texts.addView(versionView);
            }

            row.addView(texts);
            list.addView(row);
        }
    }

    private String lastScanKey() {
        return "UI_LAST_SCAN_" + mTarget.getCommandLineRepresentation();
    }

    private long lastScanTimestamp() {
        try {
            return System.getSettings().getLong(lastScanKey(), 0L);
        } catch (Exception e) {
            return 0L;
        }
    }

    private void refreshActivityLog() {
        String targetKey = DeviceState.keyOf(mTarget);
        long timestamp = Math.max(lastScanTimestamp(),
                Math.max(ActivityLog.lastScanTimestamp(targetKey),
                        DeviceState.lastPortScanTimestamp(mTarget)));
        String lastScanText;
        if (timestamp > 0) {
            lastScanText = getString(R.string.ui_last_scan_ago,
                    relativeTime(timestamp));
        } else {
            lastScanText = getString(R.string.ui_no_activity);
        }

        int count = mTarget.getOpenPorts().size();
        String openPortsText;
        if (count > 0)
            openPortsText = getString(R.string.ui_open_ports, count);
        else if (DeviceState.hasCompletedPortScan(mTarget))
            openPortsText = getString(R.string.ui_ports_count, 0);
        else
            openPortsText = getString(R.string.ui_not_scanned);

        int[] daily = ActivityLog.dailyCounts(targetKey, 7);
        updateActivityViews(R.id.toolsDetailLastScan,
                R.id.toolsDetailOpenPorts, R.id.toolsActivityChart,
                R.id.toolsActivityChartEmpty,
                lastScanText, openPortsText, daily);
    }

    private void updateActivityViews(int lastScanId, int openPortsId,
                                     int chartId, int emptyId,
                                     String lastScanText,
                                     String openPortsText, int[] daily) {
        TextView lastScan = (TextView) mRoot.findViewById(lastScanId);
        TextView openPorts = (TextView) mRoot.findViewById(openPortsId);
        ActivityChartView chart =
                (ActivityChartView) mRoot.findViewById(chartId);
        TextView empty = (TextView) mRoot.findViewById(emptyId);
        if (lastScan != null)
            lastScan.setText(lastScanText);
        if (openPorts != null)
            openPorts.setText(openPortsText);
        if (chart != null) {
            chart.setValues(daily);
            if (empty != null)
                empty.setVisibility(chart.hasActivity()
                        ? View.GONE : View.VISIBLE);
        }
    }

    /** «hace X» con el tiempo real desde el ultimo escaneo. */
    private String relativeTime(long timestamp) {
        long diffMs = Math.max(0L,
                java.lang.System.currentTimeMillis() - timestamp);
        long minutes = diffMs / 60000L;
        if (minutes < 1)
            return getString(R.string.ui_time_just_now);
        if (minutes < 60)
            return getString(R.string.ui_time_minutes, minutes);
        long hours = minutes / 60L;
        if (hours < 24)
            return getString(R.string.ui_time_hours, hours);
        return getString(R.string.ui_time_days, hours / 24L);
    }

    /** Detalle real del registro: ultimos eventos guardados. */
    private void showActivityDetail() {
        Activity activity = getActivity();
        if (activity == null || mTarget == null)
            return;
        List<ActivityLog.Event> events =
                ActivityLog.eventsFor(DeviceState.keyOf(mTarget));
        StringBuilder message = new StringBuilder();
        if (events.isEmpty()) {
            message.append(getString(R.string.ui_activity_empty_chart));
        } else {
            int shown = 0;
            for (int i = events.size() - 1; i >= 0 && shown < 20; i--, shown++) {
                ActivityLog.Event event = events.get(i);
                if (message.length() > 0)
                    message.append("\n");
                message.append(DateFormat.getDateTimeInstance(
                                DateFormat.MEDIUM, DateFormat.SHORT)
                        .format(new Date(event.timestamp)))
                        .append(" · ")
                        .append(getString(activityEventLabel(event.type)));
                if (event.type == ActivityLog.Type.SCAN)
                    message.append(" · ")
                            .append(getString(R.string.ui_ports_count,
                                    event.value));
            }
        }
        new AlertDialog.Builder(activity)
                .setTitle(R.string.ui_activity_log)
                .setMessage(message.toString())
                .setPositiveButton(R.string.ui_close, null)
                .show();
    }

    private int activityEventLabel(ActivityLog.Type type) {
        switch (type) {
            case SCAN:
                return R.string.ui_activity_event_scan;
            case MODULE:
                return R.string.ui_activity_event_module;
            case EXPORT:
                return R.string.ui_activity_event_export;
            case ADB:
                return R.string.ui_activity_event_adb;
            case ROOT:
                return R.string.ui_activity_event_root;
            case SHIZUKU:
                return R.string.ui_activity_event_shizuku;
            default:
                return R.string.ui_activity_log;
        }
    }

    // ------------------------------------------------------------------
    // Pestañas y lista de módulos
    // ------------------------------------------------------------------

    private void selectTab(int tab) {
        if (mRoot == null)
            return;
        int[] sections = new int[]{R.id.servicesSection,
                R.id.toolsSection};
        int[] texts = new int[]{R.id.tabServicesText,
                R.id.tabToolsText};
        int[] indicators = new int[]{R.id.tabServicesIndicator,
                R.id.tabToolsIndicator};
        int activeColor = resolveAttrColor(R.attr.colorOnSurface,
                R.color.md_on_surface_dark);
        int inactiveColor = resolveAttrColor(R.attr.colorOnSurfaceVariant,
                R.color.gray_text);
        int indicatorColor = ContextCompat.getColor(getActivity(),
                R.color.md_primary_dark);

        for (int i = 0; i < sections.length; i++) {
            mRoot.findViewById(sections[i]).setVisibility(
                    i == tab ? View.VISIBLE : View.GONE);
            TextView text = (TextView) mRoot.findViewById(texts[i]);
            text.setTextColor(i == tab ? activeColor : inactiveColor);
            text.setTypeface(i == tab ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
            mRoot.findViewById(indicators[i]).setBackgroundColor(
                    i == tab ? indicatorColor : Color.TRANSPARENT);
        }
    }

    private Plugin findPlugin(String className) {
        if (mAvailable == null)
            return null;
        for (Plugin plugin : mAvailable) {
            if (pluginClassName(plugin).equals(className))
                return plugin;
        }
        return null;
    }

    private void addEntry(ArrayList<ModuleEntry> entries, ModuleEntry entry) {
        if (entry != null && (entry.plugin != null
                || entry.coreTool != null
                || entry.action != ACTION_NONE))
            entries.add(entry);
    }

    /**
     * Orden de la lista: primero los seis de la imagen, en su
     * orden y solo si el módulo admite este tipo de objetivo
     * (p. ej. en un objetivo de red solo MitM de los seis), y
     * después el resto de módulos reales disponibles sin perder
     * ninguno. «Descubrir servicios» no es un plugin aparte: es el
     * escáner de puertos real lanzado sobre los puertos TCP de
     * SMB/HTTP/FTP/DNS. «Consola remota» abre Sessions, la consola
     * real existente (sesiones de Metasploit); no hay cliente
     * SSH/Telnet en la app y la descripción lo dice tal cual.
     */
    private ArrayList<ModuleEntry> buildModuleEntries() {
        ArrayList<ModuleEntry> entries = new ArrayList<ModuleEntry>();
        Plugin portScanner = findPlugin("PortScanner");

        addEntry(entries, portScanner == null ? null : new ModuleEntry(
                portScanner, R.string.ui_module_port_scan,
                R.string.ui_module_port_scan_desc, 0, 0, null, false));
        Plugin inspector = findPlugin("Inspector");
        addEntry(entries, inspector == null ? null : new ModuleEntry(
                inspector, R.string.ui_module_fingerprint,
                R.string.ui_module_fingerprint_desc, 0, 0, null, false));
        Plugin exploitFinder = findPlugin("ExploitFinder");
        addEntry(entries, exploitFinder == null ? null : new ModuleEntry(
                exploitFinder, R.string.ui_module_vulns,
                R.string.ui_module_vulns_desc, 0, 0, null, true));
        Plugin sessions = findPlugin("Sessions");
        addEntry(entries, sessions == null ? null : new ModuleEntry(
                sessions, R.string.ui_module_remote_console,
                R.string.ui_module_remote_console_desc, 0,
                R.color.md_primary_dark, null, false));
        addEntry(entries, portScanner == null ? null : new ModuleEntry(
                portScanner, R.string.ui_module_discover,
                R.string.ui_module_discover_desc, R.drawable.ic_ui_radar,
                R.color.md_secondary_dark, DISCOVER_SERVICES_PORTS, false));
        Plugin mitm = findPlugin("MITM");
        addEntry(entries, mitm == null ? null : new ModuleEntry(
                mitm, R.string.ui_module_mitm,
                R.string.ui_module_mitm_desc, 0, 0, null, false));

        // Bloque G: tras los seis de la imagen, depuración
        // inalámbrica y conexión USB (sin plugin: abren su pantalla
        // de opciones). Visibles en Herramientas / «Ver todos».
        addEntry(entries, new ModuleEntry(null,
                R.string.ui_module_wireless_debug,
                R.string.ui_module_wireless_debug_desc,
                R.drawable.ic_hex_wireless_debug,
                R.color.md_primary_dark, null, false,
                ACTION_WIRELESS_DEBUG));
        addEntry(entries, new ModuleEntry(null,
                R.string.ui_module_usb,
                R.string.ui_module_usb_desc,
                R.drawable.ic_hex_usb,
                R.color.md_secondary_dark, null, false,
                ACTION_USB));
        addEntry(entries, new ModuleEntry(null,
                R.string.ui_module_ai,
                R.string.ui_module_ai_desc,
                R.drawable.ic_hex_ai,
                R.color.md_primary_dark, null, false,
                ACTION_AI));
        addEntry(entries, new ModuleEntry(null,
                R.string.ui_module_terminal,
                R.string.ui_module_terminal_desc,
                R.drawable.ic_hex_terminal,
                R.color.md_secondary_dark, null, false,
                ACTION_TERMINAL));

        // Resto de módulos reales (Trazar ruta, Descifrador de
        // inicios de sesión, Forjador de paquetes, Router PWN y
        // cualquier plugin futuro registrado), en su orden de
        // registro y sin duplicar los seis de arriba.
        if (mAvailable != null) {
            for (Plugin plugin : mAvailable) {
                boolean alreadyListed = false;
                for (ModuleEntry entry : entries) {
                    if (entry.plugin == plugin) {
                        alreadyListed = true;
                        break;
                    }
                }
                if (!alreadyListed)
                    entries.add(new ModuleEntry(plugin));
            }
        }

        // Catálogo completo de herramientas del core
        // (core-v2.0.1): cada una con su estado real para este
        // objetivo. Van tras los módulos, así el Resumen (seis
        // de la imagen) no cambia y Herramientas las muestra
        // todas, funcionen o expliquen por qué no.
        for (CoreToolCatalog.Entry tool : CoreToolCatalog.all()) {
            Plugin plugin = tool.pluginClassName == null
                    ? null : findPlugin(tool.pluginClassName);
            entries.add(new ModuleEntry(tool, plugin));
        }

        return entries;
    }

    private void buildGrids() {
        if (mRoot == null || mEntries == null || getActivity() == null)
            return;
        // Estado de herramientas fresco en cada reconstrucción
        // (p. ej. al volver de Actualizaciones), pero leído una
        // sola vez para todas las tarjetas. Sin apartado Resumen:
        // Herramientas muestra todos los módulos.
        mInstalledVersionsCache = null;
        refreshCatalogPanel();
        ArrayList<ModuleEntry> visible = visibleCatalogEntries();
        boolean filtering = mCatalogFilter
                != CoreToolCatalog.Filter.TODOS
                || !mCatalogQuery.trim().isEmpty();
        int count = (mShowAllModules || filtering)
                ? visible.size()
                : Math.min(INITIAL_MODULES, visible.size());
        buildModuleGrid((LinearLayout) mRoot.findViewById(
                        R.id.modulesGridTools), visible, count);
        View empty = mRoot.findViewById(R.id.catalogEmpty);
        if (empty != null)
            empty.setVisibility(visible.isEmpty()
                    ? View.VISIBLE : View.GONE);
    }

    /** Buscador, chips de estado y héroe del catálogo Core. */
    private void setupCatalogPanel() {
        if (mRoot == null)
            return;
        EditText search = (EditText) mRoot.findViewById(
                R.id.catalogSearch);
        if (search != null)
            search.addTextChangedListener(new TextWatcher() {
                @Override
                public void beforeTextChanged(CharSequence text,
                                              int start, int count,
                                              int after) {
                }

                @Override
                public void onTextChanged(CharSequence text,
                                          int start, int before,
                                          int count) {
                    mCatalogQuery = text == null ? ""
                            : text.toString();
                    buildGrids();
                }

                @Override
                public void afterTextChanged(Editable editable) {
                }
            });
        bindCatalogChip(R.id.catalogFilterAll,
                CoreToolCatalog.Filter.TODOS);
        bindCatalogChip(R.id.catalogFilterInstalled,
                CoreToolCatalog.Filter.INSTALADAS);
        bindCatalogChip(R.id.catalogFilterReady,
                CoreToolCatalog.Filter.LISTAS);
        bindCatalogChip(R.id.catalogFilterNotInstalled,
                CoreToolCatalog.Filter.NO_INSTALADAS);
        View hero = mRoot.findViewById(R.id.coreHeroCard);
        if (hero != null)
            hero.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View view) {
                    // El héroe abre Actualizaciones: ahí se
                    // instala/actualiza el core de verdad.
                    AppLog.button("Catálogo: cSploit Core");
                    startActivity(new Intent(getActivity(),
                            UpdatesSettingsActivity.class));
                    getActivity().overridePendingTransition(
                            R.anim.fadeout, R.anim.fadein);
                }
            });
        updateCatalogChips();
    }

    private void bindCatalogChip(int id,
                                 final CoreToolCatalog.Filter filter) {
        View chip = mRoot.findViewById(id);
        if (chip == null)
            return;
        chip.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                mCatalogFilter = filter;
                updateCatalogChips();
                buildGrids();
            }
        });
    }

    private void updateCatalogChips() {
        if (mRoot == null)
            return;
        int[] ids = new int[]{R.id.catalogFilterAll,
                R.id.catalogFilterInstalled,
                R.id.catalogFilterReady,
                R.id.catalogFilterNotInstalled};
        CoreToolCatalog.Filter[] filters =
                CoreToolCatalog.Filter.values();
        for (int i = 0; i < ids.length; i++) {
            TextView chip = (TextView) mRoot.findViewById(ids[i]);
            if (chip == null)
                continue;
            boolean selected = filters[i] == mCatalogFilter;
            chip.setBackgroundResource(selected
                    ? R.drawable.bg_chip_filter_selected_ui
                    : R.drawable.bg_chip_filter_ui);
            chip.setTextColor(selected ? 0xFF02140A : 0xFFFFFFFF);
            chip.setTypeface(null, selected
                    ? Typeface.BOLD : Typeface.NORMAL);
        }
    }

    /** Instalada: core en disco; módulo integrado en la app. */
    private boolean entryInstalled(ModuleEntry entry) {
        return entry.coreTool == null
                || coreToolInstalled(entry.coreTool);
    }

    private boolean entryReady(ModuleEntry entry) {
        return entry.coreTool != null
                ? coreToolStatus(entry).isReady()
                : blockedReason(entry) == null;
    }

    private ArrayList<ModuleEntry> visibleCatalogEntries() {
        ArrayList<ModuleEntry> visible =
                new ArrayList<ModuleEntry>();
        for (ModuleEntry entry : mEntries) {
            boolean searchOk = entry.coreTool != null
                    ? CoreToolCatalog.matchesSearch(
                            entry.coreTool, mCatalogQuery)
                    : mCatalogQuery.trim().isEmpty()
                            || (entryName(entry) + " "
                            + entryDescription(entry))
                            .toLowerCase(Locale.ROOT).contains(
                                    mCatalogQuery.trim()
                                            .toLowerCase(
                                                    Locale.ROOT));
            if (!searchOk)
                continue;
            boolean filterOk;
            if (entry.coreTool != null) {
                filterOk = CoreToolCatalog.matchesFilter(
                        entry.coreTool, mCatalogFilter,
                        coreToolInstalled(entry.coreTool),
                        coreToolStatus(entry));
            } else if (mCatalogFilter
                    == CoreToolCatalog.Filter.INSTALADAS) {
                filterOk = true; // integrada en la app
            } else if (mCatalogFilter
                    == CoreToolCatalog.Filter.LISTAS) {
                filterOk = entryReady(entry);
            } else if (mCatalogFilter
                    == CoreToolCatalog.Filter.NO_INSTALADAS) {
                filterOk = false;
            } else {
                filterOk = true;
            }
            if (filterOk)
                visible.add(entry);
        }
        return visible;
    }

    /** Héroe y conteos del catálogo, todo medido ahora. */
    private void refreshCatalogPanel() {
        if (mRoot == null || mEntries == null)
            return;
        int installed = 0;
        int ready = 0;
        int coreWithComponent = 0;
        int coreInstalled = 0;
        for (ModuleEntry entry : mEntries) {
            if (entryInstalled(entry))
                installed++;
            if (entryReady(entry))
                ready++;
            if (entry.coreTool != null
                    && entry.coreTool.componentId != null) {
                coreWithComponent++;
                if (coreToolInstalled(entry.coreTool))
                    coreInstalled++;
            }
        }
        String coreVersion = System.getCoreVersion();
        boolean coreInstalledNow = System.isCoreInstalled();
        TextView version = (TextView) mRoot.findViewById(
                R.id.coreVersionText);
        if (version != null)
            version.setText(coreInstalledNow
                    ? (coreVersion == null
                            ? "Core instalado · versión no registrada"
                            : "v" + coreVersion + " · Instalado")
                    : "Core no instalado · toca para instalarlo");
        TextView chip = (TextView) mRoot.findViewById(
                R.id.coreStateChip);
        if (chip != null) {
            chip.setText(coreInstalledNow
                    ? "● Núcleo activo" : "○ Núcleo no instalado");
            chip.setTextColor(coreInstalledNow
                    ? 0xFF39FF6A : 0xFFFFB020);
        }
        TextView percent = (TextView) mRoot.findViewById(
                R.id.corePercentText);
        if (percent != null)
            percent.setText(coreWithComponent == 0 ? "—"
                    : Math.round(100f * coreInstalled
                            / coreWithComponent) + "%");
        setCatalogStat(R.id.catalogStatTools, mEntries.size());
        setCatalogStat(R.id.catalogStatInstalled, installed);
        setCatalogStat(R.id.catalogStatReady, ready);
    }

    private void setCatalogStat(int id, int value) {
        TextView stat = (TextView) mRoot.findViewById(id);
        if (stat != null)
            stat.setText(String.valueOf(value));
    }

    /** Versión instalada real del componente, o null. */
    private String coreToolVersion(ModuleEntry entry) {
        if (entry.coreTool == null
                || entry.coreTool.componentId == null
                || !coreToolInstalled(entry.coreTool)
                || mInstalledVersionsCache == null)
            return null;
        return mInstalledVersionsCache.get(
                entry.coreTool.componentId);
    }

    // Cuadrícula de 2 columnas como la imagen central.
    private void buildModuleGrid(LinearLayout grid,
                                 ArrayList<ModuleEntry> entries,
                                 int count) {
        grid.removeAllViews();
        LayoutInflater inflater = LayoutInflater.from(getActivity());
        for (int i = 0; i < count; i += 2) {
            LinearLayout row = new LinearLayout(getActivity());
            row.setOrientation(LinearLayout.HORIZONTAL);
            LinearLayout.LayoutParams rowParams =
                    new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT);
            if (i > 0)
                rowParams.topMargin = dp(10);
            row.setLayoutParams(rowParams);
            for (int j = i; j < Math.min(i + 2, count); j++) {
                View card = moduleCard(inflater, row,
                        entries.get(j));
                LinearLayout.LayoutParams params =
                        new LinearLayout.LayoutParams(0,
                                ViewGroup.LayoutParams.MATCH_PARENT,
                                1f);
                if (j > i)
                    params.setMarginStart(dp(10));
                card.setLayoutParams(params);
                row.addView(card);
            }
            if (count - i == 1) {
                // Hueco para que la última tarjeta no se estire.
                View spacer = new View(getActivity());
                LinearLayout.LayoutParams params =
                        new LinearLayout.LayoutParams(0,
                                ViewGroup.LayoutParams.WRAP_CONTENT,
                                1f);
                params.setMarginStart(dp(10));
                spacer.setLayoutParams(params);
                row.addView(spacer);
            }
            grid.addView(row);
        }
    }

    /**
     * Motivo real por el que un módulo no puede ejecutarse ahora
     * con este objetivo, o null si puede. Nunca se oculta el
     * módulo: Herramientas los muestra todos con su estado.
     */
    private String blockedReason(ModuleEntry entry) {
        if (entry == null || entry.plugin == null
                || mTarget == null)
            return null;
        String className = pluginClassName(entry.plugin);
        if (!entry.plugin.isAllowedTarget(mTarget)) {
            if ("RouterPwn".equals(className))
                return getString(R.string.ui_module_requires_router);
            return getString(R.string.ui_module_not_for_target);
        }
        if (PrivilegeProvider.requiresRoot(className)
                && !PrivilegeProvider.isRootActive())
            return getString(R.string.ui_module_requires_root);
        if (requiresCore(className) && !System.isCoreInstalled())
            return getString(R.string.ui_module_requires_core);
        return null;
    }

    /**
     * Módulos que de verdad ejecutan herramientas del core
     * descargable. Escaneo de puertos, Fingerprint, Trazar ruta
     * y Vulnerabilidades ya funcionan sin core ni root (TCP
     * connect + banner, ICMP/TTL y búsqueda por servicios), así
     * que sus tarjetas nunca quedan muertas por falta de core.
     */
    private boolean requiresCore(String className) {
        return "LoginCracker".equals(className)
                || "Sessions".equals(className)
                || "MITM".equals(className)
                || "PacketForger".equals(className);
        // RouterPwn es web: no requiere core.
    }

    private View moduleCard(LayoutInflater inflater, ViewGroup parent,
                            final ModuleEntry entry) {
        final Plugin plugin = entry.plugin;
        View card = inflater.inflate(R.layout.actions_list_item, parent, false);

        ImageView icon = (ImageView) card.findViewById(R.id.actionIcon);
        TextView name = (TextView) card.findViewById(R.id.actionName);
        TextView description = (TextView) card.findViewById(R.id.actionDescription);
        TextView badge = (TextView) card.findViewById(R.id.actionBadge);

        icon.setImageResource(entry.iconRes != 0
                ? entry.iconRes
                : entry.coreTool != null
                ? coreToolIcon(entry.coreTool)
                : moduleIcon(plugin));
        // Icono hexagonal degradado: sin tinte que lo aplane.
        icon.setColorFilter(null);
        if (entry.coreTool != null) {
            // Herramienta del core: nombre, qué hace y estado
            // real (instalada / requiere root / interna / no
            // viene en el core), sin fingir disponibilidad.
            name.setText(entry.coreTool.name);
            description.setMaxLines(4);
            description.setText(entry.coreTool.category.label
                    + " · " + entry.coreTool.description);
            CoreToolCatalog.Status status =
                    coreToolStatus(entry);
            badge.setText(coreToolBadge(status));
            badge.setTextColor(status.isReady() ? 0xFF39FF6A
                    : status.state
                            == CoreToolCatalog.State.NOT_IN_CORE
                            ? 0xFFB9D8C0 : 0xFFFFB020);
            badge.setVisibility(View.VISIBLE);
        } else {
            if (entry.titleRes != 0)
                name.setText(entry.titleRes);
            else
                name.setText(plugin.getName());
            if (entry.descriptionRes != 0)
                description.setText(entry.descriptionRes);
            else
                description.setText(plugin.getDescription());

            String blocked = blockedReason(entry);
            card.setAlpha(blocked != null ? 0.65f : 1f);
            int findings = (entry.findingsBadge && mTarget != null
                    && mTarget.getExploits() != null)
                    ? mTarget.getExploits().size() : 0;
            if (blocked != null) {
                badge.setText(blocked);
                badge.setVisibility(View.VISIBLE);
            } else if (findings > 0) {
                badge.setText(getString(
                        R.string.ui_module_findings, findings));
                badge.setVisibility(View.VISIBLE);
            } else {
                badge.setVisibility(View.GONE);
            }
        }

        card.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                showToolModeDialog(entry);
            }
        });
        return card;
    }

    private String pluginClassName(Plugin plugin) {
        return plugin.getClass().getSimpleName();
    }

    private int moduleIcon(Plugin plugin) {
        String name = pluginClassName(plugin);
        if (name.equals("PortScanner"))
            return R.drawable.ic_ui_radar;
        if (name.equals("Inspector"))
            return R.drawable.ic_ui_fingerprint;
        if (name.equals("ExploitFinder"))
            return R.drawable.ic_ui_bug;
        if (name.equals("MITM"))
            return R.drawable.ic_ui_lock;
        if (name.equals("Sessions"))
            return R.drawable.ic_ui_terminal;
        if (name.equals("Traceroute"))
            return R.drawable.ic_ui_share;
        if (name.equals("RouterPwn"))
            return R.drawable.ic_ui_router;
        if (name.equals("PacketForger"))
            return R.drawable.ic_ui_cube;
        if (name.equals("LoginCracker"))
            return R.drawable.ic_ui_key;
        return R.drawable.ic_ui_tools;
    }

    private int coreToolIcon(CoreToolCatalog.Entry tool) {
        if ("nmap".equals(tool.id))
            return R.drawable.ic_ui_radar;
        if ("hydra".equals(tool.id))
            return R.drawable.ic_ui_key;
        if ("ettercap".equals(tool.id) || "arpspoof".equals(tool.id))
            return R.drawable.ic_ui_lock;
        if ("dnsspoof".equals(tool.id))
            return R.drawable.ic_ui_globe;
        if ("tcpdump".equals(tool.id))
            return R.drawable.ic_ui_signal;
        if ("msf".equals(tool.id) || "msfrpcd".equals(tool.id))
            return R.drawable.ic_ui_terminal;
        if ("network-radar".equals(tool.id))
            return R.drawable.ic_ui_radar;
        return R.drawable.ic_ui_tools;
    }

    /**
     * ¿Está instalado el componente de esta herramienta? Versión
     * registrada (puntero/marcador/VERSION) o carpeta real con
     * contenido en tools/<id> (handlers: fichero en handlers/).
     * Sin ninguna de las dos, no instalada de verdad.
     */
    private boolean coreToolInstalled(CoreToolCatalog.Entry tool) {
        if (tool.componentId == null || getActivity() == null)
            return false;
        try {
            if (mInstalledVersionsCache == null)
                mInstalledVersionsCache = InstalledVersions.readAll(
                        getActivity().getFilesDir(),
                        new File(System.getRubyPath()),
                        new File(System.getMsfPath()),
                        System.getAppVersionName());
            Map<String, String> versions = mInstalledVersionsCache;
            if (versions.containsKey(tool.componentId))
                return true;
            File filesDir = getActivity().getFilesDir();
            if (tool.componentId.startsWith("handler-")) {
                File handlers = new File(filesDir, "handlers");
                String[] names = handlers.list();
                if (names != null) {
                    String wanted = tool.componentId
                            .substring("handler-".length());
                    for (String name : names)
                        if (name.contains(wanted))
                            return true;
                }
                return false;
            }
            File dir = new File(filesDir,
                    "tools/" + tool.componentId);
            String[] names = dir.list();
            return dir.isDirectory() && names != null
                    && names.length > 0;
        } catch (Exception e) {
            AppLog.error("No se pudo comprobar si «" + tool.name
                    + "» está instalada", e);
            return false;
        }
    }

    private CoreToolCatalog.Status coreToolStatus(
            ModuleEntry entry) {
        return CoreToolCatalog.evaluate(entry.coreTool,
                coreToolInstalled(entry.coreTool),
                PrivilegeProvider.isRootActive(),
                entry.plugin != null);
    }

    private String coreToolBadge(CoreToolCatalog.Status status) {
        switch (status.state) {
            case READY:
                return "● Lista para usar";
            case NOT_INSTALLED:
                return "● No instalada · ve a Actualizaciones";
            case REQUIRES_ROOT:
                return "● Instalada · requiere root/daemon";
            case NO_PLUGIN_FOR_TARGET:
                return "● No disponible para este objetivo";
            case INTERNAL_ONLY:
                return "● Servicio interno del daemon";
            default:
                return "● No viene en el core";
        }
    }


    // ------------------------------------------------------------------
    // Acciones: ejecutar módulo, botón central, exportar informe
    // ------------------------------------------------------------------

    /**
     * Comportamiento de siempre (checkNetworking, setCurrentPlugin,
     * startActivity/onActionClick), con confirmación previa si el
     * ajuste real PREF_SAFE_MODE está activo.
     */
    /**
     * Tarjeta de la rejilla: «Descubrir servicios» arranca el
     * escaneo preset al abrir; el resto abre su módulo como siempre.
     * El título de la confirmación es el de la tarjeta pulsada.
     */
    /** Nombre visible de una tarjeta de Herramientas. */
    private String entryName(ModuleEntry entry) {
        if (entry.coreTool != null)
            return entry.coreTool.name;
        if (entry.titleRes != 0)
            return getString(entry.titleRes);
        return entry.plugin != null
                ? getString(entry.plugin.getName()) : "Herramienta";
    }

    private String entryDescription(ModuleEntry entry) {
        if (entry.coreTool != null)
            return entry.coreTool.description;
        if (entry.descriptionRes != 0)
            return getString(entry.descriptionRes);
        return entry.plugin != null
                ? getString(entry.plugin.getDescription()) : "";
    }

    private String targetHost() {
        if (mTarget == null || mTarget.getAddress() == null)
            return "";
        return mTarget.getAddress().getHostAddress();
    }

    /** Herramienta de terminal equivalente en ToolCatalog. */
    private String terminalToolId(ModuleEntry entry) {
        if (entry.coreTool != null) {
            String id = entry.coreTool.id;
            if ("dnsspoof".equals(id) || "arpspoof".equals(id))
                return "ettercap";
            if ("msf".equals(id) || "msfrpcd".equals(id))
                return "metasploit";
            if ("network-radar".equals(id))
                return "nmap";
            if ("fusemounts".equals(id))
                return "python3";
            if ("sslstrip".equals(id))
                return "nikto";
            return id;
        }
        if (entry.action == ACTION_WIRELESS_DEBUG
                || entry.action == ACTION_USB)
            return "netcat";
        String className = entry.plugin == null ? ""
                : pluginClassName(entry.plugin);
        if ("PortScanner".equals(className)
                || "Inspector".equals(className))
            return "nmap";
        if ("ExploitFinder".equals(className))
            return "nikto";
        if ("Sessions".equals(className))
            return "metasploit";
        if ("MITM".equals(className))
            return "ettercap";
        if ("Traceroute".equals(className))
            return "traceroute";
        if ("LoginCracker".equals(className))
            return "hydra";
        if ("PacketForger".equals(className))
            return "hping3";
        if ("RouterPwn".equals(className))
            return "curl";
        return "nmap";
    }

    private String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    /** Comando real que arranca al elegir Terminal. */
    private String terminalCommand(ModuleEntry entry) {
        String host = targetHost();
        String quoted = shellQuote(host);
        if (entry.action == ACTION_WIRELESS_DEBUG
                || entry.action == ACTION_USB)
            return "adb devices";
        if (entry.coreTool != null) {
            String id = entry.coreTool.id;
            if ("ruby".equals(id))
                return "ruby -v";
            if ("msf".equals(id) || "msfrpcd".equals(id))
                return "msfconsole -q";
            if ("network-radar".equals(id)) {
                String subnet = host;
                int dot = host.lastIndexOf('.');
                if (dot > 0)
                    subnet = host.substring(0, dot) + ".0/24";
                return "nmap -sn " + shellQuote(subnet);
            }
            if ("fusemounts".equals(id))
                return "mount | grep -i fuse || echo 'Sin montajes FUSE visibles'";
            if ("sslstrip".equals(id))
                return "echo 'sslstrip no viene en el core; se comprueba el servicio web con Nikto'; nikto -h http://" + host;
            if ("dnsspoof".equals(id) || "arpspoof".equals(id)
                    || "ettercap".equals(id))
                return "ettercap -T -M arp:remote /" + host + "//";
            if ("tcpdump".equals(id))
                return "tcpdump -n host " + quoted;
            if ("hydra".equals(id))
                return "hydra -h";
            if ("nmap".equals(id))
                return "nmap -sV " + quoted;
        }
        String className = entry.plugin == null ? ""
                : pluginClassName(entry.plugin);
        if ("PortScanner".equals(className)) {
            return entry.presetPorts == null
                    ? "nmap -sV " + quoted
                    : "nmap -sV -p " + entry.presetPorts + " " + quoted;
        }
        if ("Inspector".equals(className))
            return "nmap -sV " + quoted;
        if ("ExploitFinder".equals(className))
            return "nikto -h http://" + host;
        if ("Sessions".equals(className))
            return "msfconsole -q";
        if ("MITM".equals(className))
            return "ettercap -T -M arp:remote /" + host + "//";
        if ("Traceroute".equals(className))
            return "traceroute " + quoted;
        if ("LoginCracker".equals(className))
            return "hydra -h";
        if ("PacketForger".equals(className))
            return "hping3 -S -p 80 " + quoted;
        if ("RouterPwn".equals(className))
            return "curl -I http://" + host;
        return "nmap -sV " + quoted;
    }

    /** Petición real que se envía a la IA al elegir IA. */
    private String aiToolPrompt(ModuleEntry entry) {
        String name = entryName(entry);
        String host = targetHost();
        String base = "Usa la herramienta «" + name + "» sobre el objetivo "
                + host + ". Ejecuta el proceso adecuado con las "
                + "herramientas internas disponibles y el permiso que "
                + "tengo elegido; no inventes resultados. Si la acción "
                + "es intrusiva o necesita datos que faltan, pide mi "
                + "confirmación o esos datos antes de actuar. ";
        String className = entry.plugin == null ? ""
                : pluginClassName(entry.plugin);
        if (entry.presetPorts != null)
            return base + "Descubre servicios con discover_services "
                    + "para ese host y resume puerto, servicio, estado "
                    + "y versión real si aparece.";
        if ("PortScanner".equals(className)
                || (entry.coreTool != null
                && "nmap".equals(entry.coreTool.id)))
            return base + "Haz port_scan de los puertos comunes "
                    + "21,22,23,25,53,80,110,139,143,443,445,3306,3389,5900,8080 "
                    + "y resume puerto, servicio, estado y detalle.";
        if ("Inspector".equals(className))
            return base + "Haz fingerprint de ese host y resume "
                    + "servicios y versiones reales detectadas.";
        if ("ExploitFinder".equals(className))
            return base + "Consulta vulnerabilities del objetivo actual "
                    + "y fingerprint si hace falta; separa hallazgos "
                    + "reales de posibilidades sin confirmar.";
        if (entry.action == ACTION_WIRELESS_DEBUG
                || entry.action == ACTION_USB)
            return base + "Consulta adb_status y usb_info y dime el "
                    + "estado real y el siguiente paso.";
        return base + "Si no hay una herramienta interna equivalente, "
                + "dilo claramente, consulta lo que sí puedas "
                + "(dispositivos, privilegios o vulnerabilidades) y "
                + "prepara los pasos exactos sin fingir que la "
                + "herramienta ya se ejecutó.";
    }

    /**
     * Al seleccionar una herramienta: IA, Terminal o Manualmente.
     * Las tarjetas IA y Terminal se abren directo para no pedir
     * el modo dentro de sí mismas.
     */
    private void showToolModeDialog(final ModuleEntry entry) {
        Activity activity = getActivity();
        if (activity == null || entry == null)
            return;
        if (entry.action == ACTION_AI || entry.action == ACTION_TERMINAL) {
            launchPlugin(entry);
            return;
        }
        LinearLayout layout = new LinearLayout(activity);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(20), dp(8), dp(20), dp(4));
        TextView message = new TextView(activity);
        message.setText(entryDescription(entry)
                + "\n\nElige cómo usarla sobre " + targetHost() + ":");
        layout.addView(message);

        final AlertDialog dialog = new AlertDialog.Builder(activity)
                .setTitle(entryName(entry))
                .setView(layout)
                .setNegativeButton(R.string.cancel, null)
                .create();

        Button ai = new Button(activity);
        ai.setText("IA");
        ai.setAllCaps(false);
        ai.setBackgroundResource(R.drawable.bg_button_primary_ui);
        ai.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                dialog.dismiss();
                AppLog.button("Herramientas: " + entryName(entry) + " con IA");
                Intent intent = new Intent(activity, AiActivity.class);
                intent.putExtra(AiActivity.EXTRA_TOOL_NAME, entryName(entry));
                intent.putExtra(AiActivity.EXTRA_TOOL_PROMPT,
                        aiToolPrompt(entry));
                intent.putExtra(AiActivity.EXTRA_AUTO_SEND, true);
                startActivity(intent);
                activity.overridePendingTransition(R.anim.fadeout,
                        R.anim.fadein);
            }
        });
        LinearLayout.LayoutParams aiParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        aiParams.topMargin = dp(14);
        ai.setLayoutParams(aiParams);
        layout.addView(ai);

        Button terminal = new Button(activity);
        terminal.setText("Terminal");
        terminal.setAllCaps(false);
        terminal.setBackgroundResource(R.drawable.bg_button_outline_ui);
        terminal.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                dialog.dismiss();
                AppLog.button("Herramientas: " + entryName(entry)
                        + " con Terminal");
                Intent intent = new Intent(activity, TerminalActivity.class);
                intent.putExtra(TerminalActivity.EXTRA_TOOL_NAME,
                        entryName(entry));
                intent.putExtra(TerminalActivity.EXTRA_TERMINAL_TOOL_ID,
                        terminalToolId(entry));
                intent.putExtra(TerminalActivity.EXTRA_COMMAND,
                        terminalCommand(entry));
                intent.putExtra(TerminalActivity.EXTRA_TARGET_HOST,
                        targetHost());
                startActivity(intent);
                activity.overridePendingTransition(R.anim.fadeout,
                        R.anim.fadein);
            }
        });
        LinearLayout.LayoutParams terminalParams =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        terminalParams.topMargin = dp(10);
        terminal.setLayoutParams(terminalParams);
        layout.addView(terminal);

        Button manual = new Button(activity);
        manual.setText("Manualmente");
        manual.setAllCaps(false);
        manual.setBackgroundResource(R.drawable.bg_button_outline_ui);
        manual.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                dialog.dismiss();
                AppLog.button("Herramientas: " + entryName(entry)
                        + " manualmente");
                launchPlugin(entry);
            }
        });
        LinearLayout.LayoutParams manualParams =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        manualParams.topMargin = dp(10);
        manual.setLayoutParams(manualParams);
        layout.addView(manual);

        dialog.show();
    }

    private void launchPlugin(final ModuleEntry entry) {
        if (entry == null)
            return;
        if (entry.coreTool != null) {
            launchCoreTool(entry);
            return;
        }
        final Activity activity = getActivity();
        if (activity == null)
            return;
        if (entry.action != ACTION_NONE) {
            if (activity == null)
                return;
            if (entry.action == ACTION_AI) {
                startActivity(new Intent(activity, AiActivity.class));
                activity.overridePendingTransition(R.anim.fadeout,
                        R.anim.fadein);
                return;
            }
            if (entry.action == ACTION_TERMINAL) {
                startActivity(new Intent(activity,
                        TerminalActivity.class));
                activity.overridePendingTransition(R.anim.fadeout,
                        R.anim.fadein);
                return;
            }
            Intent intent = new Intent(activity,
                    AdbToolsActivity.class);
            intent.putExtra(AdbToolsActivity.EXTRA_MODE,
                    entry.action == ACTION_USB
                            ? AdbToolsActivity.MODE_USB
                            : AdbToolsActivity.MODE_WIRELESS);
            startActivity(intent);
            activity.overridePendingTransition(R.anim.fadeout,
                    R.anim.fadein);
            return;
        }
        String blocked = blockedReason(entry);
        if (blocked != null) {
            openBlockedModuleDetail(entry, blocked);
            return;
        }
        launchPlugin(entry.plugin, null, entry.presetPorts != null,
                entry.presetPorts,
                entry.titleRes != 0 ? entry.titleRes : entry.plugin.getName());
    }

    private void launchPlugin(final Plugin plugin,
                              final Runnable beforeRun,
                              final boolean autoStartScan) {
        launchPlugin(plugin, beforeRun, autoStartScan, null,
                plugin == null ? 0 : plugin.getName());
    }

    private void launchPlugin(final Plugin plugin,
                              final Runnable beforeRun,
                              final boolean autoStartScan,
                              final String presetPorts,
                              final int titleRes) {
        launchPlugin(plugin, beforeRun, autoStartScan, presetPorts,
                titleRes != 0 ? getString(titleRes) : "");
    }

    private void launchPlugin(final Plugin plugin,
                              final Runnable beforeRun,
                              final boolean autoStartScan,
                              final String presetPorts,
                              final String titleText) {
        final FragmentActivity activity = getActivity();
        if (activity == null || plugin == null)
            return;
        if (!System.checkNetworking(activity))
            return;

        // MITM/PacketForger exigen root (CAP_NET_RAW/CAP_NET_ADMIN):
        // con solo Shizuku (shell) o sin privilegios se abre su
        // pantalla detallada diseño 03 con el motivo, la acción
        // que desbloquea y alternativa sin root. Nada muerto.
        if (PrivilegeProvider.requiresRoot(pluginClassName(plugin))
                && !PrivilegeProvider.isRootActive()) {
            openBlockedModuleDetail(new ModuleEntry(plugin),
                    getString(R.string.ui_module_requires_root));
            return;
        }

        boolean safeMode = false;
        try {
            safeMode = System.getSettings().getBoolean("PREF_SAFE_MODE", false);
        } catch (Exception e) {
            safeMode = false;
        }

        if (safeMode) {
            new AlertDialog.Builder(activity)
                    .setTitle(titleText)
                    .setMessage(getString(R.string.ui_confirm_run,
                            titleText,
                            mTarget == null ? "" : mTarget.toString()))
                    .setPositiveButton(R.string.yes, new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface dialog, int which) {
                            runPlugin(plugin, beforeRun, autoStartScan,
                                    presetPorts, titleText);
                        }
                    })
                    .setNegativeButton(R.string.no, null)
                    .show();
        } else {
            runPlugin(plugin, beforeRun, autoStartScan, presetPorts,
                    titleText);
        }
    }

    private void runPlugin(Plugin plugin, Runnable beforeRun,
                           boolean autoStartScan, String presetPorts,
                           String titleText) {
        Activity activity = getActivity();
        if (activity == null)
            return;
        if (beforeRun != null)
            beforeRun.run();
        ActivityLog.record(ActivityLog.Type.MODULE,
                DeviceState.keyOf(mTarget), 0);
        System.setCurrentPlugin(plugin);
        if (plugin.hasLayoutToShow()) {
            Toast.makeText(activity,
                    getString(R.string.selected).trim() + " " + titleText,
                    Toast.LENGTH_SHORT).show();
            Intent intent = new Intent(activity, plugin.getClass());
            if (autoStartScan)
                intent.putExtra(PortScanner.EXTRA_AUTO_START_SCAN, true);
            if (presetPorts != null)
                intent.putExtra(PortScanner.EXTRA_PRESET_PORTS, presetPorts);
            startActivity(intent);
            activity.overridePendingTransition(R.anim.fadeout, R.anim.fadein);
        } else {
            // Respaldo sin layout propio: pantalla detallada
            // con proceso/resultado y botón que abre la web.
            // RouterPwn ya tiene su panel propio (layout).
            openToolDetail(titleText,
                    getString(plugin.getDescription()),
                    moduleIcon(plugin), "● Lista para usar",
                    "Herramienta web para routers: se abre en el "
                            + "navegador con el objetivo actual "
                            + "como referencia. No requiere root "
                            + "ni core.",
                    null, System.isCoreInstalled(), false, null,
                    "web", "Abrir RouterPwn",
                    pluginClassName(plugin), null,
                    "https://routerpwn.com/", null, null);
        }
    }

    /**
     * Abre la pantalla detallada diseño 03 de una herramienta:
     * proceso de comprobación en vivo, tabla, resultado y botón
     * con la acción real. Sustituye a los diálogos pelados para
     * que ninguna tarjeta de Herramientas quede muerta.
     */
    private void openToolDetail(String name, String description,
                                int iconRes, String state,
                                String reason, String note,
                                boolean installed,
                                boolean requiresRoot,
                                String component, String action,
                                String actionLabel,
                                String pluginClass,
                                String daemonCommand, String url,
                                String altPluginClass,
                                String altLabel) {
        openToolDetail(name, description, iconRes, state, reason,
                note, installed, requiresRoot, component, action,
                actionLabel, pluginClass, daemonCommand, url,
                altPluginClass, altLabel, null);
    }

    private void openToolDetail(String name, String description,
                                int iconRes, String state,
                                String reason, String note,
                                boolean installed,
                                boolean requiresRoot,
                                String component, String action,
                                String actionLabel,
                                String pluginClass,
                                String daemonCommand, String url,
                                String altPluginClass,
                                String altLabel, String version) {
        Activity activity = getActivity();
        if (activity == null)
            return;
        Intent intent = new Intent(activity,
                ToolDetailActivity.class);
        intent.putExtra(ToolDetailActivity.EXTRA_VERSION,
                version);
        intent.putExtra(ToolDetailActivity.EXTRA_NAME, name);
        intent.putExtra(ToolDetailActivity.EXTRA_DESCRIPTION,
                description);
        intent.putExtra(ToolDetailActivity.EXTRA_ICON, iconRes);
        intent.putExtra(ToolDetailActivity.EXTRA_STATE, state);
        intent.putExtra(ToolDetailActivity.EXTRA_REASON, reason);
        intent.putExtra(ToolDetailActivity.EXTRA_NOTE, note);
        intent.putExtra(ToolDetailActivity.EXTRA_INSTALLED,
                installed);
        intent.putExtra(ToolDetailActivity.EXTRA_REQUIRES_ROOT,
                requiresRoot);
        intent.putExtra(ToolDetailActivity.EXTRA_COMPONENT,
                component);
        intent.putExtra(ToolDetailActivity.EXTRA_ACTION, action);
        intent.putExtra(ToolDetailActivity.EXTRA_ACTION_LABEL,
                actionLabel);
        intent.putExtra(ToolDetailActivity.EXTRA_PLUGIN_CLASS,
                pluginClass);
        intent.putExtra(ToolDetailActivity.EXTRA_DAEMON_COMMAND,
                daemonCommand);
        intent.putExtra(ToolDetailActivity.EXTRA_URL, url);
        intent.putExtra(ToolDetailActivity.EXTRA_ALT_PLUGIN_CLASS,
                altPluginClass);
        intent.putExtra(ToolDetailActivity.EXTRA_ALT_LABEL,
                altLabel);
        startActivity(intent);
        activity.overridePendingTransition(R.anim.fadeout,
                R.anim.fadein);
    }

    /** Detalle de un módulo bloqueado, con acción que desbloquea. */
    private void openBlockedModuleDetail(ModuleEntry entry,
                                         String blocked) {
        Plugin plugin = entry.plugin;
        String className = pluginClassName(plugin);
        boolean rootBlocked =
                PrivilegeProvider.requiresRoot(className)
                        && !PrivilegeProvider.isRootActive();
        boolean coreBlocked = requiresCore(className)
                && !System.isCoreInstalled();
        String action = coreBlocked ? "updates"
                : rootBlocked ? "settings" : "recheck";
        String actionLabel = coreBlocked
                ? "Ir a Actualizaciones"
                : rootBlocked ? "Ir a Ajustes (root/daemon)"
                : "Comprobar de nuevo";
        String alt = null;
        String altLabel = null;
        if ("MITM".equals(className)
                || "PacketForger".equals(className)) {
            alt = "PortScanner";
            altLabel = "Alternativa sin root: puertos";
        } else if ("LoginCracker".equals(className)
                || "Sessions".equals(className)) {
            alt = "Inspector";
            altLabel = "Alternativa sin root: fingerprint";
        }
        openToolDetail(
                entry.titleRes != 0 ? getString(entry.titleRes)
                        : getString(plugin.getName()),
                entry.descriptionRes != 0
                        ? getString(entry.descriptionRes)
                        : getString(plugin.getDescription()),
                entry.iconRes != 0 ? entry.iconRes
                        : moduleIcon(plugin),
                "● " + blocked, blocked,
                rootBlocked
                        ? "La red cruda (CAP_NET_RAW/CAP_NET_ADMIN) "
                        + "exige root/daemon; Shizuku (shell) no "
                        + "basta. Mientras tanto, la alternativa "
                        + "sin root sí funciona de verdad."
                        : coreBlocked
                        ? "Este módulo ejecuta una herramienta del "
                        + "core descargable: instálala en "
                        + "Actualizaciones y vuelve aquí."
                        : "Elige un objetivo compatible en "
                        + "Dispositivos y vuelve a intentarlo.",
                System.isCoreInstalled(),
                PrivilegeProvider.requiresRoot(className),
                null, action, actionLabel, className, null, null,
                alt, altLabel);
    }

    /**
     * Tarjeta de herramienta del core: si está lista se lanza de
     * verdad (su módulo con el objetivo, o el comando fijo del
     * daemon para Ruby); si no, diálogo en español con el motivo
     * real y el botón que lo desbloquea (Actualizaciones si
     * falta el componente, Ajustes si falta root). Las internas
     * y sslstrip explican por qué no hay nada que lanzar.
     */
    private void launchCoreTool(final ModuleEntry entry) {
        final Activity activity = getActivity();
        if (activity == null)
            return;
        final CoreToolCatalog.Entry tool = entry.coreTool;
        final CoreToolCatalog.Status status = coreToolStatus(entry);
        AppLog.button("Herramientas: " + tool.name + " ("
                + status.state + ")");
        if (status.isReady()) {
            if (tool.launch == CoreToolCatalog.Launch.PLUGIN
                    && entry.plugin != null) {
                launchPlugin(entry.plugin, null,
                        "nmap".equals(tool.id), null, tool.name);
                return;
            }
            if (tool.launch
                    == CoreToolCatalog.Launch.DAEMON_COMMAND) {
                openToolDetail(tool.name, tool.description,
                        coreToolIcon(tool),
                        coreToolBadge(status), status.reason,
                        tool.note, coreToolInstalled(tool),
                        tool.requiresRoot, tool.componentId,
                        "daemon",
                        "Ejecutar \u00ab" + tool.daemonCommand
                                + "\u00bb",
                        null, tool.daemonCommand, null, null, null,
                        coreToolVersion(entry));
                return;
            }
        }
        String action;
        String actionLabel;
        String alt = null;
        String altLabel = null;
        switch (status.state) {
            case NOT_INSTALLED:
                action = "updates";
                actionLabel = "Ir a Actualizaciones";
                break;
            case REQUIRES_ROOT:
                action = "settings";
                actionLabel = "Ir a Ajustes (root/daemon)";
                break;
            case NOT_IN_CORE:
                action = "updates";
                actionLabel = "Comprobar en Actualizaciones";
                break;
            default:
                action = "recheck";
                actionLabel = "Comprobar estado";
                break;
        }
        if (tool.pluginClassName != null
                && ("MITM".equals(tool.pluginClassName)
                || "LoginCracker".equals(tool.pluginClassName)
                || "Sessions".equals(tool.pluginClassName))) {
            alt = "MITM".equals(tool.pluginClassName)
                    ? "PortScanner" : "Inspector";
            altLabel = "Alternativa sin root";
        }
        String note = tool.note;
        if (status.state == CoreToolCatalog.State.NOT_INSTALLED
                && tool.requiresRoot
                && !PrivilegeProvider.isRootActive())
            note = (note == null ? "" : note + "\n\n")
                    + "Además, cuando esté instalada necesitará "
                    + "root/daemon activo (Ajustes); Shizuku "
                    + "(shell) no basta para esta herramienta.";
        openToolDetail(tool.name, tool.description,
                coreToolIcon(tool), coreToolBadge(status),
                status.reason, note, coreToolInstalled(tool),
                tool.requiresRoot, tool.componentId, action,
                actionLabel, tool.pluginClassName,
                tool.daemonCommand, null, alt, altLabel,
                coreToolVersion(entry));
    }

    private String buildReport() {
        StringBuilder report = new StringBuilder();
        report.append(getString(R.string.ui_report_title)).append('\n');
        report.append('\n');
        report.append(mTarget.toString()).append('\n');
        report.append(mTarget.getDisplayAddress()).append('\n');
        String vendorMac = vendorMacText();
        if (vendorMac != null && !vendorMac.isEmpty())
            report.append(vendorMac).append('\n');
        report.append(getString(R.string.ui_type)).append(": ")
                .append(mTypeLabel == null ? typeLabel() : mTypeLabel).append('\n');
        report.append(getString(R.string.ui_system)).append(": ")
                .append(mSystemLabel == null ? getString(R.string.ui_unknown)
                        : mSystemLabel).append('\n');
        long timestamp = lastScanTimestamp();
        if (timestamp > 0) {
            String when = DateFormat.getDateTimeInstance(
                    DateFormat.MEDIUM, DateFormat.SHORT).format(new Date(timestamp));
            report.append(getString(R.string.ui_last_scan, when)).append('\n');
        }
        report.append('\n');
        report.append(getString(R.string.ui_services)).append(":\n");
        List<Target.Port> ports = sortedOpenPorts();
        if (ports.isEmpty()) {
            report.append(getString(
                    DeviceState.hasCompletedPortScan(mTarget)
                            ? R.string.ui_no_open_ports
                            : R.string.ui_not_scanned)).append('\n');
        } else {
            for (Target.Port port : ports) {
                report.append(port.getNumber()).append('/')
                        .append(port.getProtocol().name().toLowerCase(Locale.US));
                if (port.haveService())
                    report.append(' ').append(port.getService().trim());
                if (port.haveVersion())
                    report.append(" - ").append(port.getVersion().trim());
                report.append('\n');
            }
        }
        return report.toString();
    }

    /**
     * Comparte el informe de texto real. Si el ajuste
     * PREF_SAVE_RESULTS está activo, antes lo guarda como .txt en
     * el almacenamiento interno de la app (filesDir/reports).
     */
    private void exportReport() {
        Activity activity = getActivity();
        if (activity == null || mTarget == null)
            return;

        String report = buildReport();

        boolean saveResults = false;
        try {
            saveResults = System.getSettings().getBoolean("PREF_SAVE_RESULTS", false);
        } catch (Exception e) {
            saveResults = false;
        }
        if (saveResults)
            saveReportToFile(activity, report);

        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("text/plain");
        send.putExtra(Intent.EXTRA_SUBJECT,
                getString(R.string.ui_report_title) + " - " + mTarget.toString());
        send.putExtra(Intent.EXTRA_TEXT, report);
        try {
            startActivity(Intent.createChooser(send,
                    getString(R.string.ui_export_report)));
            ActivityLog.record(ActivityLog.Type.EXPORT,
                    DeviceState.keyOf(mTarget), 0);
            refreshActivityLog();
        } catch (ActivityNotFoundException e) {
            Toast.makeText(activity, R.string.something_went_wrong,
                    Toast.LENGTH_SHORT).show();
        }
    }

    private void saveReportToFile(Activity activity, String report) {
        FileOutputStream output = null;
        try {
            File dir = new File(activity.getFilesDir(), "reports");
            if (!dir.exists() && !dir.mkdirs())
                return;
            String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US)
                    .format(new Date());
            File file = new File(dir, "report-" + stamp + ".txt");
            output = new FileOutputStream(file);
            output.write(report.getBytes(StandardCharsets.UTF_8));
            output.flush();
            Toast.makeText(activity, file.getAbsolutePath(),
                    Toast.LENGTH_LONG).show();
        } catch (IOException e) {
            Toast.makeText(activity, R.string.something_went_wrong,
                    Toast.LENGTH_SHORT).show();
        } finally {
            if (output != null) {
                try {
                    output.close();
                } catch (IOException e) {
                    // Nada que hacer al cerrar.
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Utilidades
    // ------------------------------------------------------------------

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP,
                value, getResources().getDisplayMetrics()));
    }

    private int resolveAttrColor(int attr, int fallbackColorRes) {
        Activity activity = getActivity();
        if (activity == null)
            return Color.GRAY;
        TypedValue value = new TypedValue();
        if (activity.getTheme().resolveAttribute(attr, value, true)) {
            if (value.resourceId != 0)
                return ContextCompat.getColor(activity, value.resourceId);
            if (value.type >= TypedValue.TYPE_FIRST_COLOR_INT
                    && value.type <= TypedValue.TYPE_LAST_COLOR_INT)
                return value.data;
        }
        return ContextCompat.getColor(activity, fallbackColorRes);
    }
}
