/*
 * This file is part of the dSploit.
 *
 * Copyleft of Simone Margaritelli aka evilsocket <evilsocket@gmail.com>
 *
 * dSploit is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * dSploit is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with dSploit.  If not, see <http://www.gnu.org/licenses/>.
 */
package org.csploit.android.net;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.LinkProperties;
import android.net.NetworkCapabilities;
import android.net.NetworkInfo;
import android.net.RouteInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import org.apache.commons.net.util.SubnetUtils;
import org.csploit.android.core.Logger;
import org.csploit.android.core.System;
import org.csploit.android.helpers.NetworkHelper;

import java.lang.reflect.Method;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.NoRouteToHostException;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Red local real (WiFi cliente, Ethernet/USB, PAN o punto de acceso
 * propio). Una interfaz de datos moviles (rmnet/ccmni/... con su
 * /30 o /32 de operador), una VPN o un tunel NO son la red local:
 * sin WiFi/LAN el constructor lanza NoRouteToHostException y la app
 * se queda sin red local en vez de inventar «Mi red local», una
 * puerta 0.0.0.0 y dispositivos que no existen.
 */
public class Network implements Comparable<Network> {
  public enum Protocol {
    TCP,
    UDP,
    ICMP,
    IGMP,
    UNKNOWN;

    public static Protocol fromString(String proto) {

      if (proto != null) {
        proto = proto.toLowerCase();

        if (proto.equals("tcp"))
          return TCP;

        else if (proto.equals("udp"))
          return UDP;

        else if (proto.equals("icmp"))
          return ICMP;

        else if (proto.equals("igmp"))
          return IGMP;
      }

      return UNKNOWN;
    }

    public String toString() {
      switch (this) {
        case ICMP:
          return "icmp";
        case IGMP:
          return "igmp";
        case TCP:
          return "tcp";
        case UDP:
          return "udp";
        default:
          return "unknown";
      }
    }
  }

  private Context mContext = null;
  private ConnectivityManager mConnectivityManager = null;
  private WifiManager mWifiManager = null;
  private DhcpInfo mInfo = null;
  private WifiInfo mWifiInfo = null;
  private NetworkInterface mInterface = null;
  private IP4Address mGateway = null;
  private IP4Address mNetmask = null;
  private IP4Address mLocal = null;
  private IP4Address mBase = null;
  private int mPrefixLength = -1;
  private boolean mIsWifi = false;
  private Method mTetheredIfacesMethod = null;

  /**
   * see http://en.wikipedia.org/wiki/Reserved_IP_addresses
   */
  private static final String[] PRIVATE_NETWORKS = {
          "10.0.0.0/8",
          "100.64.0.0/10",
          "172.16.0.0/12",
          "192.168.0.0/16"
  };

  public Network(Context context, String iface) throws SocketException, UnknownHostException {
    mContext = context == null ? null : context.getApplicationContext();
    if (mContext == null)
      mContext = context;
    if (context != null) {
      mWifiManager = (WifiManager) context.getSystemService(Context.WIFI_SERVICE);
      mConnectivityManager = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
    }
    if (mWifiManager != null) {
      try {
        mInfo = mWifiManager.getDhcpInfo();
      } catch (Exception e) {
        mInfo = null;
      }
      try {
        mWifiInfo = mWifiManager.getConnectionInfo();
      } catch (Exception e) {
        mWifiInfo = null;
      }
    }
    mTetheredIfacesMethod = mConnectivityManager == null ? null
            : getTetheredIfacesMethod(mConnectivityManager);

    if (iface != null) {
      if (initNetworkInterface(iface))
        return;
    } else {
      for (String ifname : getLocalLanInterfaces(context)) {
        if (initNetworkInterface(ifname)) {
          return;
        }
      }
    }

    // Solo datos moviles / VPN / sin conexion: no hay red local.
    // Nada de quedarse con la primera interfaz activa (rmnet /30)
    // ni con la puerta 0.0.0.0 que deja DhcpInfo sin WiFi.
    throw new NoRouteToHostException("Not connected to any WiFi/LAN network.");
  }

  private static Method getTetheredIfacesMethod(ConnectivityManager connectivityManager) {
    try {
      return connectivityManager.getClass().getDeclaredMethod("getTetheredIfaces");
    } catch (NoSuchMethodException e) {
      Logger.warning("unable to get 'ConnectivityManager#getTetheredIfaces()': " + e.getMessage());
      return null;
    }
  }

  // ------------------------------------------------------------------
  // Clasificacion de interfaces: WiFi/LAN real frente a movil/VPN
  // ------------------------------------------------------------------

  /**
   * Interfaces que ConnectivityManager clasifica como LAN real
   * (WiFi, Ethernet o PAN Bluetooth), nombre -> es WiFi. El resto
   * de transportes (celular, VPN, WiFi Aware...) no cuentan.
   */
  private static Map<String, Boolean> lanInterfacesByTransport(Context context) {
    Map<String, Boolean> lan = new HashMap<>();
    if (context == null)
      return lan;
    ConnectivityManager cm = (ConnectivityManager)
            context.getSystemService(Context.CONNECTIVITY_SERVICE);
    if (cm == null)
      return lan;
    try {
      for (android.net.Network network : cm.getAllNetworks()) {
        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
        LinkProperties props = cm.getLinkProperties(network);
        if (caps == null || props == null || props.getInterfaceName() == null)
          continue;
        String name = props.getInterfaceName();
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
          // Aunque el tunel vaya sobre WiFi, su interfaz no es la LAN.
          lan.remove(name);
          continue;
        }
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))
          lan.put(name, Boolean.TRUE);
        else if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH))
          lan.put(name, Boolean.FALSE);
      }
    } catch (Exception e) {
      Logger.warning("cannot classify interfaces by transport: " + e.getMessage());
    }
    return lan;
  }

  /** Interfaces que ConnectivityManager clasifica como no-LAN. */
  private static Set<String> nonLanInterfacesByTransport(Context context) {
    Set<String> nonLan = new HashSet<>();
    if (context == null)
      return nonLan;
    ConnectivityManager cm = (ConnectivityManager)
            context.getSystemService(Context.CONNECTIVITY_SERVICE);
    if (cm == null)
      return nonLan;
    try {
      for (android.net.Network network : cm.getAllNetworks()) {
        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
        LinkProperties props = cm.getLinkProperties(network);
        if (caps == null || props == null || props.getInterfaceName() == null)
          continue;
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                || (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                && !caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                && !caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)))
          nonLan.add(props.getInterfaceName());
      }
    } catch (Exception e) {
      Logger.warning("cannot classify interfaces by transport: " + e.getMessage());
    }
    // Si una interfaz es LAN por un transporte y no-LAN por otro
    // (p. ej. VPN sobre la misma), manda no-LAN solo para el tunel:
    // el nombre del tunel es otro, asi que aqui solo quedan fuera
    // los nombres que ningun transporte LAN reclama.
    nonLan.removeAll(lanInterfacesByTransport(context).keySet());
    return nonLan;
  }

  private static boolean hasNumberedPrefix(String name, String prefix) {
    if (!name.startsWith(prefix))
      return false;
    if (name.length() == prefix.length())
      return true;
    char next = name.charAt(prefix.length());
    return Character.isDigit(next) || next == '-' || next == '_';
  }

  /** Nombre tipico de datos moviles, tunel o interfaz virtual. */
  public static boolean isMobileOrVirtualInterfaceName(String iface) {
    if (iface == null)
      return true;
    String name = iface.toLowerCase(Locale.US);
    String[] prefixes = {
            "rmnet", "ccmni", "cc2mni", "ccemni", "pdp", "ppp", "tun",
            "tap", "vpn", "clat", "ipv4-", "v4-", "v6-", "srev", "radio",
            "wwan", "qmi", "mhi", "dummy", "ip6tnl", "sit", "gre",
            "lo", "ifb", "bond", "team", "veth", "docker", "virbr"
    };
    for (String prefix : prefixes) {
      if (name.startsWith(prefix))
        return true;
    }
    return name.contains("rmnet") || name.contains("ccmni");
  }

  /**
   * Nombre tipico de WiFi/LAN en Android: cliente WiFi (wlan),
   * punto de acceso propio (ap/swlan, no aparece en
   * ConnectivityManager como red), WiFi Direct (p2p), Ethernet o
   * USB (eth/en/usb/rndis), puente de tethering (br) y PAN (bnep).
   * Solo se usa como respaldo cuando el transporte no clasifica la
   * interfaz; nunca convierte una interfaz movil en red local.
   */
  public static boolean isLocalLanInterfaceName(String iface) {
    if (iface == null || isMobileOrVirtualInterfaceName(iface))
      return false;
    String name = iface.toLowerCase(Locale.US);
    if (name.startsWith("bt-pan") || name.startsWith("bnep"))
      return true;
    String[] prefixes = {
            "wlan", "swlan", "ap", "p2p", "eth", "en", "usb",
            "rndis", "br", "bridge", "wl", "wlp"
    };
    for (String prefix : prefixes) {
      if (hasNumberedPrefix(name, prefix))
        return true;
    }
    return false;
  }

  private static boolean isWifiInterfaceName(String iface) {
    if (iface == null)
      return false;
    String name = iface.toLowerCase(Locale.US);
    return hasNumberedPrefix(name, "wlan")
            || hasNumberedPrefix(name, "swlan")
            || hasNumberedPrefix(name, "ap")
            || hasNumberedPrefix(name, "p2p")
            || hasNumberedPrefix(name, "wl")
            || hasNumberedPrefix(name, "wlp");
  }

  /**
   * Direccion IPv4 usable como direccion local de una LAN: unicast
   * real (ni 0.0.0.0, ni loopback, ni link-local, ni multicast) con
   * una subred de verdad. Un /32 es una ruta de host (tipico de
   * datos moviles), no una red local; un /30 solo vale si la
   * interfaz ya es WiFi/LAN por transporte o nombre.
   */
  public static boolean isUsableLocalAddress(InetAddress address, int prefixLength) {
    if (!(address instanceof Inet4Address) || prefixLength < 8 || prefixLength > 31)
      return false;
    byte[] bytes = address.getAddress();
    if (bytes.length != 4 || address.isAnyLocalAddress()
            || address.isLoopbackAddress() || address.isLinkLocalAddress()
            || address.isMulticastAddress())
      return false;
    if (prefixLength <= 30) {
      long hostMask = (1L << (32 - prefixLength)) - 1;
      long host = ipv4ToLong(bytes) & hostMask;
      if (host == 0 || host == hostMask)
        return false; // direccion de red o de broadcast, no un host
    }
    return true;
  }

  /**
   * Puerta de enlace real: IPv4 unicast, distinta de la direccion
   * local y dentro de la misma subred. 0.0.0.0 (sin puerta, ruta
   * por defecto on-link de datos moviles) nunca es una puerta.
   */
  public static boolean isUsableGateway(InetAddress gateway,
                                        InetAddress local, int prefixLength) {
    if (!(gateway instanceof Inet4Address) || !(local instanceof Inet4Address)
            || prefixLength < 8 || prefixLength > 31)
      return false;
    if (gateway.isAnyLocalAddress() || gateway.isLoopbackAddress()
            || gateway.isLinkLocalAddress() || gateway.isMulticastAddress()
            || gateway.equals(local))
      return false;
    long mask = prefixLength == 0 ? 0 : (0xFFFFFFFFL << (32 - prefixLength)) & 0xFFFFFFFFL;
    if ((ipv4ToLong(gateway.getAddress()) & mask)
            != (ipv4ToLong(local.getAddress()) & mask))
      return false;
    if (prefixLength <= 30) {
      long hostMask = (1L << (32 - prefixLength)) - 1;
      long host = ipv4ToLong(gateway.getAddress()) & hostMask;
      if (host == 0 || host == hostMask)
        return false;
    }
    return true;
  }

  private static long ipv4ToLong(byte[] bytes) {
    return ((bytes[0] & 0xFFL) << 24) | ((bytes[1] & 0xFFL) << 16)
            | ((bytes[2] & 0xFFL) << 8) | (bytes[3] & 0xFFL);
  }

  private static boolean ifaceHasUsableIpv4(NetworkInterface iface) {
    if (!isIfaceConnected(iface))
      return false;
    for (InterfaceAddress ia : iface.getInterfaceAddresses()) {
      if (isUsableLocalAddress(ia.getAddress(), ia.getNetworkPrefixLength()))
        return true;
    }
    return false;
  }

  /**
   * Candidatas a red local en orden: la red activa si es LAN,
   * despues WiFi, despues Ethernet/PAN y por ultimo interfaces con
   * nombre de LAN que el transporte no clasifica (punto de acceso
   * propio). Las moviles/VPN quedan fuera siempre.
   */
  public static List<String> getLocalLanInterfaces(Context context) {
    List<String> result = new ArrayList<>();
    Map<String, Boolean> lanByTransport = lanInterfacesByTransport(context);
    Set<String> nonLan = nonLanInterfacesByTransport(context);

    // Red activa primero si es LAN real.
    if (context != null) {
      ConnectivityManager cm = (ConnectivityManager)
              context.getSystemService(Context.CONNECTIVITY_SERVICE);
      try {
        if (cm != null && cm.getActiveNetwork() != null) {
          LinkProperties props = cm.getLinkProperties(cm.getActiveNetwork());
          if (props != null && lanByTransport.containsKey(props.getInterfaceName()))
            result.add(props.getInterfaceName());
        }
      } catch (Exception e) {
        Logger.warning("cannot read active network: " + e.getMessage());
      }
    }

    List<String> wifi = new ArrayList<>();
    List<String> wired = new ArrayList<>();
    for (Map.Entry<String, Boolean> entry : lanByTransport.entrySet()) {
      if (Boolean.TRUE.equals(entry.getValue()))
        wifi.add(entry.getKey());
      else
        wired.add(entry.getKey());
    }
    Collections.sort(wifi);
    Collections.sort(wired);
    for (String name : wifi) {
      if (!result.contains(name))
        result.add(name);
    }
    for (String name : wired) {
      if (!result.contains(name))
        result.add(name);
    }

    // Respaldo por nombre (hotspot propio y similares), solo si el
    // transporte no la ha clasificado como movil/VPN y tiene una
    // IPv4 de LAN usable.
    try {
      Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
      List<String> byName = new ArrayList<>();
      while (interfaces != null && interfaces.hasMoreElements()) {
        NetworkInterface iface = interfaces.nextElement();
        String name = iface.getName();
        if (result.contains(name) || nonLan.contains(name)
                || !isLocalLanInterfaceName(name))
          continue;
        if (ifaceHasUsableIpv4(iface))
          byName.add(name);
      }
      Collections.sort(byName, new Comparator<String>() {
        @Override
        public int compare(String a, String b) {
          int rankA = isWifiInterfaceName(a) ? 0 : 1;
          int rankB = isWifiInterfaceName(b) ? 0 : 1;
          return rankA != rankB ? rankA - rankB : a.compareTo(b);
        }
      });
      result.addAll(byName);
    } catch (SocketException e) {
      System.errorLogging(e);
    }
    return result;
  }

  public boolean initNetworkInterface(String iface) {
    mInterface = null;
    mGateway = null;
    mLocal = null;
    mNetmask = null;
    mBase = null;
    mPrefixLength = -1;
    mIsWifi = false;
    try {
      if (iface == null) {
        List<String> candidates = getLocalLanInterfaces(mContext);
        if (candidates.isEmpty())
          return false;
        iface = candidates.get(0);
      }

      Map<String, Boolean> lanByTransport = lanInterfacesByTransport(mContext);
      if (lanByTransport.containsKey(iface)) {
        mIsWifi = Boolean.TRUE.equals(lanByTransport.get(iface));
      } else if (nonLanInterfacesByTransport(mContext).contains(iface)
              || !isLocalLanInterfaceName(iface)) {
        // Datos moviles, VPN o interfaz desconocida: no es la red
        // local aunque sea la unica activa y tenga IP.
        Logger.warning("interface " + iface + " is not a WiFi/LAN interface, ignoring it");
        return false;
      } else {
        mIsWifi = isWifiInterfaceName(iface);
      }

      mInterface = NetworkInterface.getByName(iface);
      if (mInterface == null || !isIfaceConnected(mInterface))
        return false;
      // Las interfaces moviles/tunel son punto a punto; WiFi y
      // Ethernet no. PAN Bluetooth puede serlo y ya viene
      // clasificado como LAN por transporte o nombre.
      String lower = iface.toLowerCase(Locale.US);
      if (mInterface.isPointToPoint()
              && !lower.startsWith("bt-pan") && !lower.startsWith("bnep"))
        return false;

      InterfaceAddress chosen = null;
      int chosenScore = Integer.MAX_VALUE;
      for (InterfaceAddress ia : mInterface.getInterfaceAddresses()) {
        InetAddress address = ia.getAddress();
        int prefix = ia.getNetworkPrefixLength();
        if (!isUsableLocalAddress(address, prefix))
          continue;
        // Preferir RFC1918 frente a una direccion publica alias.
        int score = address.isSiteLocalAddress() ? 0 : 1;
        if (score < chosenScore) {
          chosenScore = score;
          chosen = ia;
        }
      }
      if (chosen == null)
        return false;

      mLocal = new IP4Address(chosen.getAddress());
      mPrefixLength = chosen.getNetworkPrefixLength();
      applyNetmask();
      Logger.warning("local LAN interface: " + iface + " "
              + mLocal + "/" + mPrefixLength);

      updateGateway();
      return true;
    } catch (Exception e) {
      Logger.error("Error: " + e.getLocalizedMessage());
      mInterface = null;
      mGateway = null;
      mLocal = null;
      mNetmask = null;
      mBase = null;
      mPrefixLength = -1;
    }
    return false;
  }

  /** Mascara y base desde el prefijo real (o el ancho si WIDE_SCAN). */
  private void applyNetmask() throws UnknownHostException {
    int prefix = mPrefixLength;
    try {
      if (System.getSettings().getBoolean("WIDE_SCAN", false)) {
        for (String cidr : PRIVATE_NETWORKS) {
          SubnetUtils privateNetwork = new SubnetUtils(cidr);
          if (privateNetwork.getInfo().isInRange(mLocal.toString())) {
            int widePrefix = Integer.parseInt(cidr.substring(cidr.indexOf('/') + 1));
            if (widePrefix < prefix)
              prefix = widePrefix;
            break;
          }
        }
      }
    } catch (Exception e) {
      Logger.warning("cannot read WIDE_SCAN: " + e.getMessage());
    }
    mPrefixLength = prefix;
    long mask = (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
    byte[] maskBytes = new byte[]{
            (byte) (mask >> 24), (byte) (mask >> 16),
            (byte) (mask >> 8), (byte) mask};
    mNetmask = new IP4Address(maskBytes);
    byte[] localBytes = mLocal.toByteArray();
    byte[] baseBytes = new byte[4];
    for (int i = 0; i < 4; i++)
      baseBytes[i] = (byte) (localBytes[i] & maskBytes[i]);
    mBase = new IP4Address(baseBytes);
  }

  /**
   * Puerta real o ninguna: ruta por defecto de LinkProperties,
   * DhcpInfo solo si es el WiFi cliente de esta misma direccion, y
   * la tabla de rutas como respaldo. Todo candidato pasa
   * isUsableGateway, asi que 0.0.0.0 jamas queda como puerta.
   */
  private void updateGateway() {
    mGateway = null;
    if (mInterface == null || mLocal == null)
      return;
    String iface = mInterface.getName();

    // 1) Ruta por defecto declarada por el sistema para esta interfaz.
    if (mConnectivityManager != null) {
      try {
        for (android.net.Network network : mConnectivityManager.getAllNetworks()) {
          LinkProperties props = mConnectivityManager.getLinkProperties(network);
          if (props == null || !iface.equals(props.getInterfaceName()))
            continue;
          for (RouteInfo route : props.getRoutes()) {
            InetAddress gateway = route.getGateway();
            if (route.isDefaultRoute() && gateway != null
                    && isUsableGateway(gateway, mLocal.toInetAddress(), mPrefixLength)) {
              mGateway = new IP4Address(gateway);
              return;
            }
          }
        }
      } catch (Exception e) {
        Logger.warning("cannot read routes for " + iface + ": " + e.getMessage());
      }
    }

    // 2) DHCP del WiFi cliente, solo si habla de esta direccion.
    if (mIsWifi && mInfo != null && mInfo.gateway != 0 && mInfo.ipAddress != 0) {
      try {
        IP4Address dhcpLocal = new IP4Address(mInfo.ipAddress);
        IP4Address dhcpGateway = new IP4Address(mInfo.gateway);
        if (dhcpLocal.equals(mLocal)
                && isUsableGateway(dhcpGateway.toInetAddress(),
                mLocal.toInetAddress(), mPrefixLength)) {
          mGateway = dhcpGateway;
          return;
        }
      } catch (UnknownHostException e) {
        Logger.warning(e.getMessage());
      }
    }

    // 3) Tabla de rutas / ip route (con Shizuku o daemon si hace falta).
    try {
      String gateway = NetworkHelper.getIfaceGateway(iface);
      if (gateway != null) {
        InetAddress parsed = InetAddress.getByName(gateway);
        if (isUsableGateway(parsed, mLocal.toInetAddress(), mPrefixLength)) {
          mGateway = new IP4Address(parsed);
          return;
        }
      }
    } catch (Exception e) {
      Logger.warning("gateway lookup failed for " + iface + ": " + e.getMessage());
    }
    Logger.warning("no usable gateway on " + iface + " (none invented)");
  }

  public void onCoreAttached() {
    if (haveGateway())
      return;
    updateGateway();
    if (!haveGateway())
      return;
    Target gateway = new Target(getGatewayAddress(), getGatewayHardware());
    String ssid = getSSID();
    if (!ssid.isEmpty())
      gateway.setAlias(ssid);
    System.addOrderedTarget(gateway);
  }

  public boolean equals(Network network) {
    if (network == null || mInterface == null || network.mInterface == null
            || mLocal == null || network.mLocal == null)
      return false;
    return mInterface.getName().equals(network.mInterface.getName())
            && mLocal.equals(network.mLocal)
            && mPrefixLength == network.mPrefixLength;
  }

  public boolean isInternal(byte[] address) {
    if (address == null || mLocal == null || mNetmask == null
            || address.length != 4)
      return false;
    byte[] local = mLocal.toByteArray();
    byte[] mask = mNetmask.toByteArray();
    for (int i = 0; i < local.length; i++)
      if ((local[i] & mask[i]) != (address[i] & mask[i]))
        return false;
    return true;
  }

  public boolean isInternal(String ip) {
    try {
      return ip != null && isInternal(InetAddress.getByName(ip).getAddress());
    } catch (UnknownHostException e) {
      Logger.error(e.getMessage());
    }
    return false;
  }

  public boolean isInternal(InetAddress address) {
    return address != null && isInternal(address.getAddress());
  }

  public static boolean isWifiConnected(Context context) {
    if (context == null)
      return false;
    ConnectivityManager manager = (ConnectivityManager)
            context.getSystemService(Context.CONNECTIVITY_SERVICE);
    if (manager == null)
      return false;
    try {
      for (android.net.Network network : manager.getAllNetworks()) {
        NetworkCapabilities caps = manager.getNetworkCapabilities(network);
        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))
          return true;
      }
      return false;
    } catch (Exception e) {
      NetworkInfo info = manager.getNetworkInfo(ConnectivityManager.TYPE_WIFI);
      return info != null && info.isConnected() && info.isAvailable();
    }
  }

  public static boolean isConnectivityAvailable(Context context) {
    if (context == null)
      return false;
    ConnectivityManager manager = (ConnectivityManager)
            context.getSystemService(Context.CONNECTIVITY_SERVICE);
    if (manager == null)
      return false;
    NetworkInfo info = manager.getActiveNetworkInfo();
    return info != null && info.isConnected();
  }

  public boolean isConnected() {
    return mInterface != null && isIfaceConnected(mInterface)
            && mLocal != null
            && isUsableLocalAddress(mLocal.toInetAddress(), mPrefixLength);
  }

  /** true si esta red local es WiFi (cliente o punto de acceso). */
  public boolean isWifi() {
    return mIsWifi;
  }

  /**
   * SSID solo del WiFi cliente realmente conectado con esta misma
   * direccion local; en Ethernet/hotspot/movil no hay SSID que
   * atribuir a la puerta.
   */
  public String getSSID() {
    if (!mIsWifi || mWifiInfo == null || mLocal == null)
      return "";
    try {
      if (mWifiInfo.getNetworkId() == -1 || mWifiInfo.getIpAddress() == 0)
        return "";
      if (!new IP4Address(mWifiInfo.getIpAddress()).equals(mLocal))
        return "";
      String res = mWifiInfo.getSSID();
      if (res == null || res.equals("<unknown ssid>"))
        return "";
      res = res.trim();
      if (res.length() >= 2 && res.startsWith("\"") && res.endsWith("\""))
        res = res.substring(1, res.length() - 1);
      return res;
    } catch (Exception e) {
      return "";
    }
  }

  public int getNumberOfAddresses() {
    if (mPrefixLength < 0)
      return 0;
    if (mPrefixLength >= 31)
      return 2;
    long hosts = (1L << (32 - mPrefixLength)) - 2;
    return hosts > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) hosts;
  }

  public IP4Address getStartAddress() {
    return mBase;
  }

  public String getNetworkMasked() {
    return mBase == null ? "" : mBase.toString();
  }

  public String getNetworkRepresentation() {
    if (mBase == null || mPrefixLength < 0)
      return "";
    return mBase.toString() + "/" + mPrefixLength;
  }

  public DhcpInfo getInfo() {
    return mInfo;
  }

  public InetAddress getNetmaskAddress() {
    return mNetmask == null ? null : mNetmask.toInetAddress();
  }

  public int getPrefixLength() {
    return mPrefixLength;
  }

  public boolean haveGateway() {
    return mGateway != null && mLocal != null
            && isUsableGateway(mGateway.toInetAddress(),
            mLocal.toInetAddress(), mPrefixLength);
  }

  public boolean isTetheringEnabled() {
    if (mTetheredIfacesMethod == null || mConnectivityManager == null) {
      return false;
    }
    try {
      String[] ifaces = (String[]) mTetheredIfacesMethod.invoke(mConnectivityManager);
      return ifaces != null && ifaces.length > 0;
    } catch (Exception e) {
      Logger.error("unable to retrieve tethered ifaces: " + e.getMessage());
      return false;
    }
  }

  public InetAddress getGatewayAddress() {
    return haveGateway() ? mGateway.toInetAddress() : null;
  }

  public byte[] getGatewayHardware() {
    if (getSSID().isEmpty() || mWifiInfo == null)
      return null;
    String bssid = mWifiInfo.getBSSID();
    if (bssid == null || "02:00:00:00:00:00".equals(bssid))
      return null;
    return Endpoint.parseMacAddress(bssid);
  }

  @Nullable
  public byte[] getLocalHardware() {
    try {
      return mInterface == null ? null : mInterface.getHardwareAddress();
    } catch (SocketException e) {
      System.errorLogging(e);
    }
    return null;
  }

  public String getLocalAddressAsString() {
    return mLocal == null ? "" : mLocal.toString();
  }

  public InetAddress getLocalAddress() {
    return mLocal == null ? null : mLocal.toInetAddress();
  }

  @Override
  public int compareTo(@NonNull Network another) {
    if (mBase == null || another.mBase == null)
      return mBase == another.mBase ? 0 : (mBase == null ? 1 : -1);
    if (mBase.equals(another.mBase)) {
      return mPrefixLength - another.mPrefixLength;
    }
    return mBase.compareTo(another.mBase);
  }

  private static boolean isIfaceConnected(NetworkInterface networkInterface) {
    try {
      return networkInterface != null && networkInterface.isUp()
              && !networkInterface.isLoopback()
              && !networkInterface.getInterfaceAddresses().isEmpty();
    } catch (SocketException e) {
      return false;
    }
  }

  /**
   * Interfaces de red local real disponibles (WiFi/LAN), nunca
   * datos moviles ni VPN. Con contexto se clasifica por transporte;
   * sin el, por nombre y direccion usable.
   */
  public static List<String> getAvailableInterfaces(Context context) {
    List<String> candidates = getLocalLanInterfaces(context);
    List<String> result = new ArrayList<>();
    for (String name : candidates) {
      try {
        NetworkInterface iface = NetworkInterface.getByName(name);
        if (iface != null && ifaceHasUsableIpv4(iface)
                && !result.contains(name))
          result.add(name);
      } catch (SocketException e) {
        System.errorLogging(e);
      }
    }
    return result;
  }

  public static List<String> getAvailableInterfaces() {
    return getAvailableInterfaces(null);
  }

  public NetworkInterface getInterface() {
    return mInterface;
  }
}
