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

import android.util.Log;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionHandler;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import org.csploit.android.core.Profiler;
import org.csploit.android.net.http.ClientAllowlist;
import org.csploit.android.core.System;

public class Proxy implements Runnable{
  private static final String TAG = "HTTP.PROXY";
  private static final int BACKLOG = 50;
  private static final int CLIENT_TIMEOUT_MS = 30000;

  private InetAddress mAddress = null;
  private int mPort = System.HTTP_PROXY_PORT;
  private volatile boolean mRunning = false;
  private volatile ServerSocket mSocket = null;
  private volatile ThreadPoolExecutor mPool = null;
  private OnRequestListener mRequestListener = null;
  private ArrayList<ProxyFilter> mFilters = null;
  private String mHostRedirect = null;
  private int mPortRedirect = 80;

  // Carries the accepted socket so the pool's rejection handler (and
  // stop(), for still-queued tasks) can close it instead of leaking it.
  private class ClientTask implements Runnable{
    private final Socket mClient;

    ClientTask(Socket client){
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
      try{
        new ProxyThread(mClient, mRequestListener, mFilters,
          mHostRedirect, mPortRedirect).run();
      } catch(Exception e){
        // ProxyThread could not even be set up: do not leak the socket.
        // (On the normal path it owns the socket, possibly handing the
        // response stream off to a StreamThread.)
        closeClient();
      }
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

  public interface ProxyFilter{
    String onDataReceived(String headers, String data);
  }

  public interface OnRequestListener{
    void onRequest(boolean https, String address, String hostname, ArrayList<String> headers);
  }

  public Proxy(InetAddress address, int port) throws IOException{
    mAddress = address;
    mPort = port;
    mSocket = new ServerSocket(mPort, BACKLOG, mAddress);
    mFilters = new ArrayList<ProxyFilter>();
  }

  public Proxy(String address, int port) throws IOException{
    this(InetAddress.getByName(address), port);
  }

  public void setOnRequestListener(OnRequestListener listener){
    mRequestListener = listener;
  }

  public void setRedirection(String host, int port){
    mHostRedirect = host;
    mPortRedirect = port;
  }

  public void setFilter(ProxyFilter filter){
    mFilters.clear();

    if(filter != null)
      mFilters.add(filter);
  }

  public void addFilter(ProxyFilter filter){
    mFilters.add(filter);
  }

  public void stop(){
    Log.d(TAG, "Stopping proxy ...");

    mRunning = false;

    try{
      if(mSocket != null)
        mSocket.close();
    } catch(IOException e){

    }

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

  public void run(){

    try{
      if(mSocket == null)
        mSocket = new ServerSocket(mPort, BACKLOG, mAddress);

      if(mPool == null || mPool.isShutdown())
        mPool = newClientPool();

      ThreadPoolExecutor pool = mPool;

      Log.d(TAG, "Proxy started on " + mAddress + ":" + mPort);

      mRunning = true;

      while(mRunning && mSocket != null){
        Socket client = null;
        try{
          Profiler.instance().profile("client spawn");

          client = mSocket.accept();
          // Fase 2: solo objetivo/IP propia/loopback; el resto se
          // cierra sin leer nada (nada de proxy abierto en la LAN).
          if(!ClientAllowlist.check("HTTP proxy", client.getInetAddress())){
            client.close();
            client = null;
            continue;
          }
          client.setSoTimeout(CLIENT_TIMEOUT_MS);

          pool.execute(new ClientTask(client));
          // The pool/task owns the socket now (the rejection handler
          // closes it if the task is refused).
          client = null;

          Profiler.instance().profile("client spawn");
        } catch(Exception e){
          if(client != null){
            try{
              client.close();
            } catch(IOException ignored){

            }
          }

          if(!mRunning || mSocket == null || mSocket.isClosed())
            break;
        }
      }

      Log.d(TAG, "Proxy stopped.");
    } catch(IOException e){
      System.errorLogging(e);
    }
  }
}
