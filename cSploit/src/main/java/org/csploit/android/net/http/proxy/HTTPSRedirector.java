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
package org.csploit.android.net.http.proxy;

import android.content.Context;

import org.csploit.android.core.Logger;
import org.csploit.android.core.System;
import org.csploit.android.net.http.RequestParser;

import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionHandler;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;

public class HTTPSRedirector implements Runnable
{
  private static final int BACKLOG = 50;
  private static final int CLIENT_TIMEOUT_MS = 30000;

  private static final String KEYSTORE_FILE = "csploit.p12";
  private static final String KEYSTORE_PASS = "1234";

  private Context mContext = null;
  private InetAddress mAddress = null;
  private int mPort = System.HTTPS_REDIR_PORT;
  private volatile boolean mRunning = false;
  private volatile SSLServerSocket mSocket = null;
  private volatile ThreadPoolExecutor mPool = null;

  // Carries the accepted socket so the pool's rejection handler (and
  // stop(), for still-queued tasks) can close it instead of leaking it.
  private class ClientTask implements Runnable{
    private final SSLSocket mClient;

    ClientTask(SSLSocket client){
      mClient = client;
    }

    void closeClient(){
      try{
        mClient.close();
      } catch(IOException e){

      }
    }

    @Override
    public void run(){
      handleClient(mClient);
    }
  }

  private static ThreadPoolExecutor newClientPool(){
    ThreadPoolExecutor pool = new ThreadPoolExecutor(
      4, 16, 60L, TimeUnit.SECONDS,
      new ArrayBlockingQueue<Runnable>(64),
      new RejectedExecutionHandler(){
        @Override
        public void rejectedExecution(Runnable task, ThreadPoolExecutor executor){
          if(task instanceof ClientTask)
            ((ClientTask) task).closeClient();
        }
      });
    pool.allowCoreThreadTimeOut(true);
    return pool;
  }

  public HTTPSRedirector(Context context, InetAddress address, int port) throws IOException, KeyStoreException, CertificateException, NoSuchAlgorithmException, UnrecoverableKeyException, KeyManagementException{
    mContext = context;
    mAddress = address;
    mPort = port;
    mSocket = getSSLSocket();
  }

  private SSLServerSocket getSSLSocket() throws IOException, KeyStoreException, CertificateException, NoSuchAlgorithmException, UnrecoverableKeyException, KeyManagementException{
    KeyStore keyStore = KeyStore.getInstance("PKCS12");
    keyStore.load(mContext.getAssets().open(KEYSTORE_FILE), KEYSTORE_PASS.toCharArray());

    KeyManagerFactory keyMan = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    keyMan.init(keyStore, KEYSTORE_PASS.toCharArray());

    SSLContext sslContext = SSLContext.getInstance("TLS");
    sslContext.init(keyMan.getKeyManagers(), null, null);

    SSLServerSocketFactory sslFactory = sslContext.getServerSocketFactory();

    return (SSLServerSocket) sslFactory.createServerSocket(mPort, BACKLOG, mAddress);
  }

  public void stop(){
    Logger.debug("Stopping HTTPS redirector ...");

    mRunning = false;

    try{
      if(mSocket != null)
        mSocket.close();
    }
    catch(IOException e){ }

    mSocket = null;

    ThreadPoolExecutor pool = mPool;
    mPool = null;

    if(pool != null){
      // Queued clients will never run: close their sockets. Running
      // tasks are bounded by the client socket timeout.
      List<Runnable> pending = pool.shutdownNow();
      for(Runnable task : pending){
        if(task instanceof ClientTask)
          ((ClientTask) task).closeClient();
      }
    }
  }

  private void handleClient(SSLSocket client){
    try{
      String clientAddress = client.getInetAddress().getHostAddress();

      Logger.debug("Incoming connection from " + clientAddress);

      InputStream reader = client.getInputStream();

      // Apache's default header limit is 8KB.
      byte[] buffer = new byte[8192];
      int read = 0;
      String serverName = null;

      // Read the header and rebuild it
      if((read = reader.read(buffer, 0, 8192)) > 0){
        ByteArrayInputStream byteArrayInputStream = new ByteArrayInputStream(buffer, 0, read);
        BufferedReader bReader = new BufferedReader(new InputStreamReader(byteArrayInputStream));
        StringBuilder builder = new StringBuilder();
        String line = null;
        ArrayList<String> headers = new ArrayList<String>();
        boolean headersProcessed = false;

        while((line = bReader.readLine()) != null){
          if(headersProcessed == false){
            headers.add(line);

            // \r\n\r\n received ?
            if(line.trim().isEmpty())
              headersProcessed = true;

            else if(line.indexOf(':') != -1){
              String[] split = line.split(":", 2);
              String header = split[0].trim(),
                value = split[1].trim();

              // Extract the real request target.
              if(header.equals("Host"))
                serverName = value;

              if(header != null)
                line = header + ": " + value;
            }
          }

          // build the patched request
          builder.append(line + "\n");
        }


        if(serverName != null){
          BufferedOutputStream writer = new BufferedOutputStream(client.getOutputStream());

          String request = builder.toString(),
            url = RequestParser.getUrlFromRequest(serverName, request),
            response = "HTTP/1.1 302 Found\n" +
              "Location: " + url + "\n" +
              "Connection: close\n\n";

          CookieCleaner.getInstance().addCleaned(clientAddress, serverName);
          HTTPSMonitor.getInstance().addURL(clientAddress, url);

          Logger.warning("Redirecting " + clientAddress + " to " + url);

          writer.write(response.getBytes());
          writer.flush();

          writer.close();
        }
      }

      reader.close();
    }
    catch(Exception e){
      System.errorLogging(e);
    }
    finally{
      try{
        client.close();
      }
      catch(IOException e){ }
    }
  }

  @Override
  public void run(){
    try{
      Logger.debug("HTTPS redirector started on " + mAddress + ":" + mPort);

      if(mSocket == null)
        mSocket = getSSLSocket();

      if(mPool == null || mPool.isShutdown())
        mPool = newClientPool();

      ThreadPoolExecutor pool = mPool;

      mRunning = true;

      while(mRunning && mSocket != null){
        SSLSocket client = null;
        try{
          client = (SSLSocket) mSocket.accept();
          client.setSoTimeout(CLIENT_TIMEOUT_MS);

          pool.execute(new ClientTask(client));
          // The pool/task owns the socket now (the rejection handler
          // closes it if the task is refused).
          client = null;
        }
        catch(Exception e){
          if(client != null){
            try{
              client.close();
            }
            catch(IOException ignored){ }
          }

          if(!mRunning || mSocket == null || mSocket.isClosed())
            break;
        }
      }

      Logger.debug("HTTPS redirector stopped.");
    }
    catch(Exception e){
      System.errorLogging(e);
    }
  }
}
