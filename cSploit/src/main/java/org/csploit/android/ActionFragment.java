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
import org.csploit.android.core.Plugin;
import org.csploit.android.core.PrivilegeProvider;
import org.csploit.android.core.System;
import org.csploit.android.gui.ActivityChartView;
import org.csploit.android.gui.BottomNav;
import org.csploit.android.gui.dialogs.FinishDialog;
import org.csploit.android.net.DeviceState;
import org.csploit.android.net.Target;
import org.csploit.android.plugins.PortScanner;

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

/**
 * Pantalla 02: detalle del dispositivo y módulos.
 *
 * Todos los datos mostrados son reales: estado de conexión, IP,
 * fabricante y MAC del objetivo, tipo/sistema solo cuando se conocen
 * (router por puerta de enlace, tipo y SO detectados por el
 * Inspector), latencia medida en segundo plano, puertos abiertos
 * detectados y último escaneo lanzado desde esta pantalla.
 *
 * La rejilla muestra primero los seis módulos de la imagen de
 * referencia, en su orden y con sus nombres (Escaneo de puertos,
 * Fingerprint, Vulnerabilidades, Consola remota, Descubrir
 * servicios y MitM), cableados a módulos reales; el resto de
 * módulos reales sigue en «Ver todos» / pestaña Herramientas.
 * No hay interruptores decorativos: Consola remota (sesiones de
 * Metasploit) y MitM (sesión de spoofing interna de su actividad)
 * no exponen un estado activo comprobable desde esta pantalla ni
 * una acción segura de encendido sin configurar, así que ambas
 * tarjetas llevan chevron como las demás.
 */
public class ActionFragment extends Fragment {

    private static final int TAB_SUMMARY = 0;
    private static final int TAB_SERVICES = 1;
    private static final int TAB_TOOLS = 2;

    /** Módulos visibles en Resumen; el resto está en Herramientas. */
    private static final int SUMMARY_MODULES = 6;

    private ArrayList<Plugin> mAvailable = null;
    private ArrayList<ModuleEntry> mEntries = null;

    /**
     * Una tarjeta de la rejilla. La lista de entradas es extensible:
     * para añadir tarjetas nuevas (p. ej. «Depuración inalámbrica» y
     * «Conexión USB» de otro bloque) basta añadir su ModuleEntry en
     * buildModuleEntries() tras los seis de la imagen y los módulos
     * restantes; la rejilla, «Ver todos» y Herramientas las recogen
     * sin más cambios. titleRes/descriptionRes a 0 usan el nombre y
     * la descripción propios del plugin.
     */
    /** Tarjetas sin plugin (bloque G): abren AdbToolsActivity. */
    static final int ACTION_NONE = 0;
    static final int ACTION_WIRELESS_DEBUG = 1;
    static final int ACTION_USB = 2;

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
    }

    /** Puertos TCP de «Descubrir servicios»: FTP, DNS, HTTP, SMB, HTTPS, SMB, HTTP alternativo. */
    private static final String DISCOVER_SERVICES_PORTS =
            "21,53,80,139,443,445,8080";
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

        BottomNav.setup(activity, v, BottomNav.TOOLS, new Runnable() {
            @Override
            public void run() {
                scanNow();
            }
        });

        mTarget = System.getCurrentTarget();
        if (mTarget == null) {
            new FinishDialog(getString(R.string.warning),
                    getString(R.string.something_went_wrong), activity).show();
            return;
        }

        mAvailable = System.getPluginsForTarget();
        mEntries = buildModuleEntries();
        buildGrids();

        v.findViewById(R.id.tabSummary).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                selectTab(TAB_SUMMARY);
            }
        });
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
                selectTab(TAB_TOOLS);
            }
        });
        // Sin boton «Escanear ahora»: el escaneo de puertos sigue
        // en su tarjeta y en el boton central. Orden pedido:
        // herramientas -> registro de actividad -> exportar informe.
        View.OnClickListener exportListener = new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                exportReport();
            }
        };
        v.findViewById(R.id.exportReportButton)
                .setOnClickListener(exportListener);
        v.findViewById(R.id.toolsExportReportButton)
                .setOnClickListener(exportListener);
        // El chevron del registro abre el detalle real de eventos.
        View.OnClickListener activityListener = new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                showActivityDetail();
            }
        };
        v.findViewById(R.id.activityLogCard)
                .setOnClickListener(activityListener);
        v.findViewById(R.id.toolsActivityLogCard)
                .setOnClickListener(activityListener);

        selectTab(TAB_SUMMARY);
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
        icon.setImageResource(typeIcon());
        icon.setBackgroundResource(typeIconBackground());
        icon.setColorFilter(typeIconTint());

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

    private int typeIconBackground() {
        if (looksRouter()
                || mTarget.getType() == Target.Type.NETWORK)
            return R.drawable.bg_icon_green_ui;
        if (looksMobile())
            return R.drawable.bg_icon_purple_ui;
        if (looksTv())
            return R.drawable.bg_icon_orange_ui;
        return R.drawable.bg_icon_blue_ui;
    }

    private int typeIconTint() {
        if (looksRouter()
                || mTarget.getType() == Target.Type.NETWORK)
            return ContextCompat.getColor(getActivity(), R.color.md_primary_dark);
        if (looksMobile())
            return Color.parseColor("#FFA78BFA");
        if (looksTv())
            return Color.parseColor("#FFFB923C");
        return ContextCompat.getColor(getActivity(), R.color.md_secondary_dark);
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
            icon.setImageResource(R.drawable.ic_ui_globe);
            icon.setBackgroundResource(R.drawable.bg_icon_blue_ui);
            icon.setColorFilter(ContextCompat.getColor(getActivity(),
                    R.color.md_secondary_dark));
            icon.setPadding(dp(10), dp(10), dp(10), dp(10));
            icon.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            row.addView(icon, new LinearLayout.LayoutParams(dp(44), dp(44)));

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
            titleView.setTextSize(15);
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
        updateActivityViews(R.id.detailLastScan, R.id.detailOpenPorts,
                R.id.activityChart, R.id.activityChartEmpty,
                lastScanText, openPortsText, daily);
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
    // Pestañas y rejilla de módulos
    // ------------------------------------------------------------------

    private void selectTab(int tab) {
        if (mRoot == null)
            return;
        int[] sections = new int[]{R.id.summarySection, R.id.servicesSection,
                R.id.toolsSection};
        int[] texts = new int[]{R.id.tabSummaryText, R.id.tabServicesText,
                R.id.tabToolsText};
        int[] indicators = new int[]{R.id.tabSummaryIndicator,
                R.id.tabServicesIndicator, R.id.tabToolsIndicator};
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
                || entry.action != ACTION_NONE))
            entries.add(entry);
    }

    /**
     * Orden de la rejilla: primero los seis de la imagen, en su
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
                R.string.ui_module_discover_desc, R.drawable.ic_ui_share,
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
                R.drawable.ic_ui_wireless_debug,
                R.color.md_primary_dark, null, false,
                ACTION_WIRELESS_DEBUG));
        addEntry(entries, new ModuleEntry(null,
                R.string.ui_module_usb,
                R.string.ui_module_usb_desc,
                R.drawable.ic_ui_usb,
                R.color.md_secondary_dark, null, false,
                ACTION_USB));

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

        return entries;
    }

    private void buildGrids() {
        if (mRoot == null || mEntries == null || getActivity() == null)
            return;
        buildModuleGrid((LinearLayout) mRoot.findViewById(R.id.modulesGridSummary),
                Math.min(SUMMARY_MODULES, mEntries.size()));
        buildModuleGrid((LinearLayout) mRoot.findViewById(R.id.modulesGridTools),
                mEntries.size());
    }

    private void buildModuleGrid(LinearLayout grid, int count) {
        grid.removeAllViews();
        LayoutInflater inflater = LayoutInflater.from(getActivity());
        for (int i = 0; i < count; i += 2) {
            LinearLayout row = new LinearLayout(getActivity());
            row.setOrientation(LinearLayout.HORIZONTAL);
            LinearLayout.LayoutParams rowParams = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT);
            if (i > 0)
                rowParams.topMargin = dp(10);
            row.setLayoutParams(rowParams);

            row.addView(moduleCard(inflater, row, mEntries.get(i), true));
            if (i + 1 < count) {
                row.addView(moduleCard(inflater, row, mEntries.get(i + 1), false));
            } else {
                View spacer = new View(getActivity());
                LinearLayout.LayoutParams spacerParams = new LinearLayout.LayoutParams(
                        0, 1, 1f);
                spacerParams.setMarginStart(dp(10));
                spacer.setLayoutParams(spacerParams);
                row.addView(spacer);
            }
            grid.addView(row);
        }
    }

    private View moduleCard(LayoutInflater inflater, ViewGroup parent,
                            final ModuleEntry entry, boolean firstColumn) {
        final Plugin plugin = entry.plugin;
        View card = inflater.inflate(R.layout.actions_list_item, parent, false);
        // Altura de la fila: nombres largos (2 líneas) no dejan la
        // tarjeta vecina más baja que la suya.
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.MATCH_PARENT, 1f);
        if (!firstColumn)
            params.setMarginStart(dp(10));
        card.setLayoutParams(params);

        ImageView icon = (ImageView) card.findViewById(R.id.actionIcon);
        TextView name = (TextView) card.findViewById(R.id.actionName);
        TextView description = (TextView) card.findViewById(R.id.actionDescription);
        TextView badge = (TextView) card.findViewById(R.id.actionBadge);

        icon.setImageResource(entry.iconRes != 0
                ? entry.iconRes : moduleIcon(plugin));
        icon.setColorFilter(entry.tintColorRes != 0
                ? ContextCompat.getColor(getActivity(), entry.tintColorRes)
                : moduleIconTint(plugin));
        if (entry.titleRes != 0)
            name.setText(entry.titleRes);
        else
            name.setText(plugin.getName());
        if (entry.descriptionRes != 0)
            description.setText(entry.descriptionRes);
        else
            description.setText(plugin.getDescription());

        int findings = (entry.findingsBadge && mTarget != null
                && mTarget.getExploits() != null)
                ? mTarget.getExploits().size() : 0;
        if (findings > 0) {
            badge.setText(getString(R.string.ui_module_findings, findings));
            badge.setVisibility(View.VISIBLE);
        } else {
            badge.setVisibility(View.GONE);
        }

        card.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                launchPlugin(entry);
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
            return R.drawable.ic_ui_wifi;
        if (name.equals("PacketForger"))
            return R.drawable.ic_ui_terminal;
        if (name.equals("LoginCracker"))
            return R.drawable.ic_ui_fingerprint;
        return R.drawable.ic_ui_tools;
    }

    private int moduleIconTint(Plugin plugin) {
        String name = pluginClassName(plugin);
        if (name.equals("Inspector") || name.equals("Traceroute")
                || name.equals("Sessions"))
            return ContextCompat.getColor(getActivity(), R.color.md_secondary_dark);
        if (name.equals("ExploitFinder") || name.equals("PacketForger")
                || name.equals("LoginCracker"))
            return Color.parseColor("#FFA78BFA");
        if (name.equals("MITM") || name.equals("RouterPwn"))
            return Color.parseColor("#FFFB923C");
        return ContextCompat.getColor(getActivity(), R.color.md_primary_dark);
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
    private void launchPlugin(final ModuleEntry entry) {
        if (entry == null)
            return;
        if (entry.action != ACTION_NONE) {
            Activity activity = getActivity();
            if (activity == null)
                return;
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
        final FragmentActivity activity = getActivity();
        if (activity == null || plugin == null)
            return;
        if (!System.checkNetworking(activity))
            return;

        // MITM/PacketForger exigen root (CAP_NET_RAW/CAP_NET_ADMIN):
        // con solo Shizuku (shell) o sin privilegios se avisa claro y
        // no se abre el modulo fingiendo que puede funcionar.
        if (PrivilegeProvider.requiresRoot(pluginClassName(plugin))
                && !PrivilegeProvider.isRootActive()) {
            new AlertDialog.Builder(activity)
                    .setTitle(R.string.ui_requires_root_title)
                    .setMessage(getString(R.string.ui_requires_root_msg,
                            getString(plugin.getName())))
                    .setPositiveButton(R.string.ui_go_settings,
                            new DialogInterface.OnClickListener() {
                                @Override
                                public void onClick(DialogInterface dialog,
                                                    int which) {
                                    startActivity(new Intent(activity,
                                            SettingsUiActivity.class));
                                }
                            })
                    .setNegativeButton(R.string.cancel, null)
                    .show();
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
                    .setTitle(titleRes)
                    .setMessage(getString(R.string.ui_confirm_run,
                            getString(titleRes),
                            mTarget == null ? "" : mTarget.toString()))
                    .setPositiveButton(R.string.yes, new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface dialog, int which) {
                            runPlugin(plugin, beforeRun, autoStartScan,
                                    presetPorts, titleRes);
                        }
                    })
                    .setNegativeButton(R.string.no, null)
                    .show();
        } else {
            runPlugin(plugin, beforeRun, autoStartScan, presetPorts, titleRes);
        }
    }

    private void runPlugin(Plugin plugin, Runnable beforeRun,
                           boolean autoStartScan, String presetPorts,
                           int titleRes) {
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
                    getString(R.string.selected) + getString(titleRes),
                    Toast.LENGTH_SHORT).show();
            Intent intent = new Intent(activity, plugin.getClass());
            if (autoStartScan)
                intent.putExtra(PortScanner.EXTRA_AUTO_START_SCAN, true);
            if (presetPorts != null)
                intent.putExtra(PortScanner.EXTRA_PRESET_PORTS, presetPorts);
            startActivity(intent);
            activity.overridePendingTransition(R.anim.fadeout, R.anim.fadein);
        } else {
            // Actividad real, no el contexto de aplicación:
            // startActivity desde aplicación sin
            // FLAG_ACTIVITY_NEW_TASK cierra la app (RouterPwn).
            plugin.onActionClick(activity);
        }
    }

    /**
     * Botón central de escaneo: abre el escáner de puertos real y lo arranca
     * de verdad (extra de autoarranque que PortScanner consume), no
     * solo la pantalla. En objetivo de red o sin escáner disponible
     * avisa con un error claro y no finge un escaneo.
     */
    private void scanNow() {
        if (mTarget == null || getActivity() == null)
            return;
        if (mTarget.getType() == Target.Type.NETWORK) {
            Toast.makeText(getActivity(),
                    R.string.ui_scan_network_target_error,
                    Toast.LENGTH_LONG).show();
            return;
        }
        Plugin portScanner = null;
        if (mAvailable != null) {
            for (Plugin plugin : mAvailable) {
                if (plugin instanceof PortScanner) {
                    portScanner = plugin;
                    break;
                }
            }
        }
        if (portScanner == null) {
            Toast.makeText(getActivity(), R.string.ui_scan_unavailable,
                    Toast.LENGTH_LONG).show();
            return;
        }
        launchPlugin(portScanner, new Runnable() {
            @Override
            public void run() {
                try {
                    System.getSettings().edit()
                            .putLong(lastScanKey(), java.lang.System.currentTimeMillis())
                            .apply();
                } catch (Exception e) {
                    // Sin registro si las preferencias no están disponibles.
                }
                if (mRoot != null)
                    refreshActivityLog();
            }
        }, true);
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
