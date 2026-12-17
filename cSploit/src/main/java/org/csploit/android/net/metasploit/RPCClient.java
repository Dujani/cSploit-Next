package org.csploit.android.net.metasploit;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLConnection;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.StringTokenizer;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.msgpack.MessagePack;
import org.msgpack.MessageTypeException;
import org.msgpack.packer.Packer;
import org.msgpack.type.*;
import org.msgpack.unpacker.Unpacker;
import org.msgpack.unpacker.Converter;

import org.csploit.android.core.System;
import org.csploit.android.core.Logger;

//TODO: add license and write down that we had taken part of this code from armitage

@SuppressWarnings("rawtypes")
public class RPCClient
{
  private URL u;
  private URLConnection huc;
  private String token;
  private static volatile MessagePack msgpack = null;
  private final Map callCache = new HashMap();
  private final Lock lock = new ReentrantLock();
  private final boolean mRemote;

  private static final Pattern 	GET_FILENAME 	= Pattern.compile("[^/]+$");
  private static final Pattern 	GET_FUNC 		= Pattern.compile("`([^']+)");

  private final boolean mLoopback;

  static boolean isLoopbackHost(String host) {
    return "127.0.0.1".equals(host) || "::1".equals(host)
            || "localhost".equalsIgnoreCase(host);
  }

  /**
   * Fase 2: TLS obligatorio. En loopback se acepta el certificado
   * autofirmado que msfrpcd genera por instalación (no hay CA que lo
   * firme; el riesgo residual es un proceso local que ocupe el puerto
   * antes que nuestro hijo, mitigado en MsfRpcdService conectando solo
   * tras el Ready propio y con contraseña aleatoria desconocida para
   * terceros). Fuera de loopback se usa la verificación por defecto de
   * Android: cadena válida + hostname, sin trust managers permisivos.
   */
  public RPCClient(final String host, final String username, final String password, final int port, final boolean ssl) throws IOException, MSFException
  {
    if (!ssl)
      throw new IOException("msfrpcd without TLS is not allowed");
    mLoopback = isLoopbackHost(host);
    u = new URL("https", host, port, "/api/");

    if(msgpack==null)
      msgpack = new MessagePack();

    login(username, password);

    mRemote = !(host.equals("127.0.0.1") || System.getNetwork().isInternal(host));
  }

  private SSLSocketFactoryHolder mLoopbackTls = null;

  // Holder perezoso para no crear el SSLContext en cada llamada.
  private static class SSLSocketFactoryHolder {
    final javax.net.ssl.SSLSocketFactory factory;
    SSLSocketFactoryHolder() throws IOException {
      try {
        TrustManager[] trustManagers = new TrustManager[] {
          new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
              throw new CertificateException("client certificates not accepted");
            }
            public void checkServerTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
              // Solo loopback (ver constructor): msfrpcd local usa un
              // certificado autofirmado generado en el dispositivo.
              if (chain == null || chain.length == 0)
                throw new CertificateException("empty certificate chain");
            }
            public X509Certificate[] getAcceptedIssuers() {
              return new X509Certificate[0];
            }
          }
        };
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, trustManagers, new SecureRandom());
        factory = context.getSocketFactory();
      } catch (Exception e) {
        throw new IOException("cannot create loopback TLS context", e);
      }
    }
  }

  protected void writeCall(String methodName, Object[] args) throws IOException {
    huc = u.openConnection();
    if (huc instanceof HttpsURLConnection && mLoopback) {
      HttpsURLConnection https = (HttpsURLConnection) huc;
      if (mLoopbackTls == null)
        mLoopbackTls = new SSLSocketFactoryHolder();
      https.setSSLSocketFactory(mLoopbackTls.factory);
      https.setHostnameVerifier(new HostnameVerifier() {
        public boolean verify(String hostname, SSLSession session) {
          return isLoopbackHost(hostname);
        }
      });
    }
    // Fuera de loopback: SSLSocketFactory y HostnameVerifier por
    // defecto de Android (cadena + hostname), sin tocar.
    huc.setDoOutput(true);
    huc.setDoInput(true);
    huc.setUseCaches(false);
    huc.setConnectTimeout(10000);
    huc.setRequestProperty("Content-Type", "binary/message-pack");
    huc.setReadTimeout(0);
    OutputStream os = huc.getOutputStream();
    Packer pk = msgpack.createPacker(os);
    pk.writeArrayBegin(args.length+1);
    pk.write(methodName);
    for (Object arg : args)
      pk.write(arg);
    pk.writeArrayEnd();
    pk.close();
    os.close();
  }

  //IOExceptions for data connection, Runtime Exception for msgpack errors
  protected Value readResp() throws IOException, MsgpackException {
    InputStream is = huc.getInputStream();
    Unpacker unpk = null;
    try
    {
      unpk = msgpack.createUnpacker(is);
      return unpk.readValue();
    }
    catch ( IOException ioe) // RuntimeExceptions for msgpack stuff.
    {
      throw new MsgpackException(ioe);
    }
    finally
    {
      if(unpk!=null)
        unpk.close();
    }
  }


  @SuppressWarnings("unchecked")
  protected Map exec (String methname, Object[] params) throws IOException, MsgpackException, MSFException
  {
    Object response = null;
    try {
      synchronized(this) {
        lock.lock();
        writeCall(methname, params);
        response = readResp();
      }
    }
    finally
    {
      lock.unlock();
    }
    response = unMsg((Value)response);
    if (response instanceof Map) {
      return (Map)response;
    }
    else {
      Map temp = new HashMap();
      temp.put("response", response);
      return temp;
    }
  }

  private void login ( String username, String password) throws IOException, MSFException
  {
    try
    {
			/* login to msf server */
      Map results = exec("auth.login",new Object[]{ username, password });

      /* Fase 2: el token vive solo en memoria (campo de esta
         instancia); nunca se guarda en disco ni se registra. */
      String tempToken = results.get("token").toString();

      /* generate a non-expiring token and use that */
      results = exec("auth.token_generate", new Object[]{ tempToken });
      token = results.get("token").toString();

      /* invalidate the temporary login token right away */
      try {
        exec("auth.logout", new Object[]{ tempToken });
      } catch (Exception ignored) {
        // Si el servidor no soporta logout, el token temporal caduca
        // solo por inactividad; el permanente sigue en memoria.
      }
    }
    catch ( MsgpackException me)
    {
      throw new IOException(me);
    }
  }

  /** Caches certain calls and checks cache for re-executing them.
   * If not cached or not cacheable, calls exec. */
  @SuppressWarnings("unchecked")
  private Object cacheExecute(String methodName, Object[] params) throws IOException, MSFException, MsgpackException {
    if (methodName.equals("module.info") || methodName.equals("module.options") || methodName.equals("module.compatible_payloads") || methodName.equals("core.version")) {
      StringBuilder keysb = new StringBuilder(methodName);

      for(Object o : params)
        keysb.append(o.toString());

      String key = keysb.toString();
      Object result = callCache.get(key);

      if(result != null)
        return result;

      result = exec(methodName, params);
      callCache.put(key, result);
      return result;
    }
    return exec(methodName, params);
  }

  public Object call(String method) throws IOException, MSFException
  {
    try
    {
      Object[] tmp = new Object[] { token };
      return cacheExecute(method, tmp);
    }
    catch ( MsgpackException me)
    {
      throw new IOException(me);
    }
  }

  @SuppressWarnings("unchecked")
  public Object call(String method, Object... args) throws IOException, MSFException
  {
    try
    {
      Object[] local_array = new Object[args.length+1];
      local_array[0] = token;
      java.lang.System.arraycopy(args, 0, local_array, 1, args.length);
      return cacheExecute(method, local_array);
    }
    catch ( MsgpackException me)
    {
      throw new IOException(me);
    }
  }

  @SuppressWarnings("unchecked")
  public void updateSessions() {
    Map<Integer,Map<String,Object>> openSessions;
    Integer[] ids;

    try {
      openSessions = (Map<Integer, Map<String, Object>>) call("session.list");
      ids = openSessions.keySet().toArray(new Integer[openSessions.size()]);

      java.util.Set<String> seen = new java.util.HashSet<String>();
      for(Integer id : ids) {
        try {
          String type = (String)openSessions.get(id).get("type");
          String uuid = (String)openSessions.get(id).get("uuid");
          Session s = null;
          // No crear otro ShellSession (otro hilo) si la sesión
          // ya se conoce: se reutiliza la existente.
          for (org.csploit.android.net.Target known :
                  org.csploit.android.core.System.getTargets()) {
            for (Session existing : known.getSessions()) {
              if (uuid != null && uuid.equals(existing.getUuid())
                      || uuid == null
                      && existing.getJobId() == id) {
                s = existing;
                break;
              }
            }
            if (s != null)
              break;
          }
          if (s != null) {
            seen.add(s.getUuid() != null ? s.getUuid()
                    : "job:" + s.getJobId());
            continue;
          }
          if("shell".equals(type)) {
            s = new ShellSession(id,openSessions.get(id));
          } else if("meterpreter".equals(type)) {
            //TODO
            s = new Session(id,openSessions.get(id));
          } else {
            s = new Session(id,openSessions.get(id));
          }
          // La sesión pertenece a su objetivo real, no al que
          // esté seleccionado en pantalla.
          if (s.getTarget() != null)
            s.getTarget().addSession(s);
          seen.add(s.getUuid() != null ? s.getUuid()
                  : "job:" + s.getJobId());
        } catch ( UnknownHostException e) {
          Logger.info(e.getMessage());
        }
      }
      // session.list respondió: lo que ya no lista Metasploit
      // no sigue «Activo» en la app.
      for (org.csploit.android.net.Target target :
              org.csploit.android.core.System.getTargets()) {
        java.util.Iterator<Session> it =
                target.getSessions().iterator();
        while (it.hasNext()) {
          Session old = it.next();
          String key = old.getUuid() != null ? old.getUuid()
                  : "job:" + old.getJobId();
          if (!seen.contains(key))
            it.remove();
        }
      }
    } catch (IOException e) {
      e.printStackTrace();
    } catch (MSFException e) {
      e.printStackTrace();
    }
  }

  public boolean isRemote() {
    return mRemote;
  }

  /**
   * Fase 2: cierra la sesión RPC (auth.logout si el servidor lo
   * soporta) y borra el token de memoria. Llamar al desconectar; el
   * token no debe sobrevivir a la conexión ni copiarse a disco/logs.
   */
  public void close() {
    String current = token;
    token = null;
    callCache.clear();
    if (current != null) {
      try {
        exec("auth.logout", new Object[]{ current });
      } catch (Exception ignored) {
      }
    }
  }

  public boolean isConnected() {
    try {
      exec("core.version", new Object[]{});
      return true;
    } catch (MSFException | MsgpackException | IOException e) {
      return false;
    }
  }

  // Errors from server
  public static class MSFException extends Exception {
    public MSFException(String message) {
      super(message);
    }
  }

  //Errors from msgpack
  private static class MsgpackException extends Exception {
    public MsgpackException(Exception ex) {
      super(ex);
    }
  }

  /**
   * Decodes a response recursively from MessagePackObject to a normal Java object
   * @param src MessagePack response
   * @return decoded object
   */
  @SuppressWarnings("unchecked")
  private Object unMsg(Value src) throws MsgpackException, MSFException
  {
    Object out = src;
    Iterator i;
    try
    {
      Converter conv = new Converter(msgpack,src);
      switch(src.getType())
      {
        case MAP:
          Map hout = new HashMap(conv.readMapBegin());
          i = conv.iterator();
          try
          {
            while(i.hasNext())
              hout.put(unMsg((Value)i.next()), unMsg((Value)i.next()));
          }
          catch ( MessageTypeException mte)
          {
            //FIXME: https://github.com/muga/msgpack-java-0.7/issues/2
          }
          finally
          {
            conv.readMapEnd(false);
          }
          out = hout;
          // special snippet for msfrpcd exceptions handling
          if(hout.containsKey("error") && hout.containsKey("error_class"))
          {
            MSFException msfex = new MSFException((String)hout.get("error_message"));
            ArrayList<StackTraceElement> trace = new ArrayList<StackTraceElement>();
            StackTraceElement[] trace_a;
            String file,filename,func;
            int line;
            Matcher matcher;
            for(String str : (ArrayList<String>)hout.get("error_backtrace"))
            {
              try
              {
                StringTokenizer strTok = new StringTokenizer(str, ":");
                if(strTok.countTokens() != 3)
                  throw new RuntimeException("more then 2 ':'");
                file = strTok.nextToken();
                if((matcher = GET_FILENAME.matcher(file)) == null || !matcher.find())
                  throw new RuntimeException("cannot find filename");
                filename = matcher.group();
                line = Integer.parseInt(strTok.nextToken());
                func = strTok.nextToken();
                if((matcher = GET_FUNC.matcher(func)) == null || !matcher.find())
                  throw new RuntimeException("cannot find method name");
                trace.add(new StackTraceElement(filename, matcher.group(1), file, line));
              }
              catch ( Exception e)
              {
                Logger.warning("cannot parse \""+str+"\" as stack trace");
                System.errorLogging(e);
              }
            }
            trace_a = new StackTraceElement[trace.size()];
            trace_a = trace.toArray(trace_a);
            msfex.setStackTrace(trace_a);
            throw msfex;
          }
          break;
        case ARRAY:
          out = new ArrayList(conv.readArrayBegin());
          i = conv.iterator();
          try
          {
            while(i.hasNext())
              ((ArrayList)out).add(unMsg((Value)i.next()));
          }
          catch ( MessageTypeException mte)
          {
            //FIXME: https://github.com/muga/msgpack-java-0.7/issues/2
          }
          finally
          {
            conv.readArrayEnd(false);
          }
          break;
        case BOOLEAN:
          out = conv.readBoolean();
          break;
        case FLOAT:
          out = conv.readFloat();
          break;
        case INTEGER:
          out = conv.readInt();
          break;
        case NIL:
          conv.readNil();
          out = null;
          break;
        case RAW:
          out = conv.readString();
      }
    }
    catch ( IOException ioe)
    {
      throw new MsgpackException(ioe);
    }
    catch ( MessageTypeException mte)
    {
      throw new MsgpackException(mte);
    }
    return out;
  }

}