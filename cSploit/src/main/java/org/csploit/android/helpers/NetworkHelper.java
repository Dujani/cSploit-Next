package org.csploit.android.helpers;

import org.apache.commons.compress.utils.IOUtils;
import org.csploit.android.core.*;
import org.csploit.android.core.System;
import org.csploit.android.tools.Ip;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.net.InetAddress;

/**
 * A class that provide some useful network-related static methods
 */
public final class NetworkHelper {
  /**
   * translate an OUI to it's integer representation
   * @param macAddress the 6-byte array that represent a mac address
   * @return the OUI integer
   */
  public static int getOUICode(byte[] macAddress) {
    return (macAddress[0] << 16) | (macAddress[1] << 8) | macAddress[2];
  }

  /**
   * translate an OUI to it's integer representation
   * @param hexOui a string that hold OUI in hexadecimal form ( e.g. "ACDE48" )
   * @return the OUI integer
   */
  public static int getOUICode(String hexOui) {
    return Integer.parseInt(hexOui, 16);
  }

  /**
   * compare two byte[] comparing their length and each of their values.
   * @return -1 if {@code a} is less than {@code b}, 0 if are equals, +1 if {@code a} is greater than {@code b}
   */
  public static int compareByteArray(byte[] a, byte[] b) {
    int result;

    result = a.length - b.length;

    if(result != 0) {
      return result;
    }

    for(int i = 0; i < a.length; i++) {
      result = ((short) a[i] & 0xFF) - ((short) b[i] & 0xFF);
      if(result != 0) {
        return result;
      }
    }

    return 0;
  }

  /**
   * compare two {@link InetAddress}
   * @return -1 if {@code a} is less than {@code b}, 0 if are equals, +1 if {@code a} is greater than {@code b}
   */
  public static int compareInetAddresses(InetAddress a, InetAddress b) {
    return compareByteArray(a.getAddress(), b.getAddress());
  }

  public static String getIfaceGateway(String iface) {
    if (iface == null)
      return null;
    Pattern pattern = Pattern.compile(String.format("^%s\\t+00000000\\t+([0-9A-F]{8})", Pattern.quote(iface)), Pattern.CASE_INSENSITIVE);
    BufferedReader reader = null;
    String line;

    try {
      reader = new BufferedReader(new InputStreamReader(new FileInputStream("/proc/net/route")));

      while ((line = reader.readLine()) != null) {
        Matcher matcher = pattern.matcher(line);
        if (!matcher.find()) {
          continue;
        }
        String rawAddress = matcher.group(1);
        StringBuilder sb = new StringBuilder();
        for (int i = 6; ; i -= 2) {
          String part = rawAddress.substring(i, i + 2);
          sb.append(Integer.parseInt(part, 16));
          if (i > 0) {
            sb.append('.');
          } else {
            break;
          }
        }
        String res = sb.toString();
        // 0.0.0.0 es una ruta por defecto on-link (tipica de datos
        // moviles punto a punto), no una puerta de enlace.
        if ("0.0.0.0".equals(res))
          continue;
        Logger.debug("found system default gateway for interface " + iface + ": " + res);
        return res;
      }
    } catch (IOException e) {
      System.errorLogging(e);
    } finally {
      IOUtils.closeQuietly(reader);
    }

    Logger.warning("falling back to ip");

    return getIfaceGatewayUsingIp(iface);
  }

  private static String getIfaceGatewayUsingIp(String iface) {
    if(!System.isCoreInitialized()) {
      // Sin daemon root, Shizuku (shell) si puede leer las rutas:
      // camino real del proveedor de privilegios, con la lista
      // blanca del UserService. Si Shizuku no esta activo, null.
      if (iface == null)
        return null;
      String routes = PrivilegeProvider.execShell(
              new String[]{"ip", "route", "show", "dev", iface});
      if (routes == null)
        return null;
      Matcher matcher = Pattern.compile(
              "^default via ([0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+)",
              Pattern.MULTILINE).matcher(routes);
      if (!matcher.find() || "0.0.0.0".equals(matcher.group(1)))
        return null;
      return matcher.group(1);
    }

    final StringBuilder sb = new StringBuilder();

    try {
      Child process = System.getTools().ip.getGatewayForIface(iface, new Ip.GatewayReceiver() {
        @Override
        public void onGatewayFound(String gateway) {
          sb.append(gateway);
        }
      });
      process.join();
    } catch (ChildManager.ChildNotStartedException | InterruptedException e) {
      System.errorLogging(e);
    }

    return sb.length() > 0 ? sb.toString() : null;
  }
}
