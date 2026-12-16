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
package org.csploit.android.net.http.server;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionHandler;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import org.csploit.android.core.System;
import org.csploit.android.core.Logger;
import org.csploit.android.net.http.ClientAllowlist;

public class Server implements Runnable
{
  private static final int BACKLOG = 50;
  private static final int MAX_FILE_SIZE = 10 * 1024 * 1024;
  private static final int CLIENT_TIMEOUT_MS = 30000;

  private InetAddress mAddress = null;
  private int mPort = System.HTTP_SERVER_PORT;
  private volatile boolean mRunning = false;
  private volatile ServerSocket mSocket = null;
  private volatile ThreadPoolExecutor mPool = null;
  private String mResourcePath = null;
  private String mResourceContentType = null;
  private byte[] mResourceData = null;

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
        new ServerThread(mClient, mResourceData, mResourceContentType).run();
      } catch(Exception e){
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

  public Server(InetAddress address, int port, String resourcePath, String resourceContentType) throws IOException{
    mAddress = address;
    mPort = port;
    mSocket = new ServerSocket(mPort, BACKLOG, mAddress);

    if(resourcePath != null && resourceContentType != null)
      setResource(resourcePath, resourceContentType);
  }

  public Server(String address, int port, String resourcePath, String resourceContentType) throws IOException{
    this(InetAddress.getByName(address), port, resourcePath, resourceContentType);
  }

  public Server(String address, int port) throws IOException{
    this(address, port, null, null);
  }

  public Server(InetAddress address, int port) throws IOException{
    this(address, port, null, null);
  }

  public void setResource(String path, String contentType) throws IOException {
    // preload resource data; check the size before opening/reading it
    File file = new File(path);

    if(!file.isFile())
      throw new IOException("Resource file does not exist: " + path);

    long size = file.length();

    if(size > MAX_FILE_SIZE)
      throw new IOException("Max allowed file size is " + MAX_FILE_SIZE + " bytes.");

    byte[] data = new byte[(int) size];
    FileInputStream is = null;

    try{
      is = new FileInputStream(file);

      int offset = 0,
        read = 0;

      while(offset < size && (read = is.read(data, offset, (int) (size - offset))) >= 0){
        if(read == 0)
          break;
        offset += read;
      }

      if(offset < size)
        throw new IOException("Could not completely read file " + file.getName() + " .");

      // The file grew between length() and the read: refuse the extra data
      // instead of silently serving a truncated resource.
      if(is.read() != -1)
        throw new IOException("Resource file changed size while reading: " + path);
    }
    finally{
      if(is != null){
        try{
          is.close();
        } catch(IOException e){

        }
      }
    }

    // Only publish the new resource once it was read completely.
    mResourcePath = path;
    mResourceContentType = contentType;
    mResourceData = data;
  }

  public String getResourceURL(){
    return "http://" + mAddress.getHostAddress() + ":" + mPort + "/";
  }

  public void stop(){
    Logger.debug("Stopping server ...");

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

      Logger.debug("Server started on " + mAddress + ":" + mPort);

      mRunning = true;

      while(mRunning && mSocket != null){
        Socket client = null;
        try{
          client = mSocket.accept();
          // Fase 2: solo objetivo/IP propia/loopback.
          if(!ClientAllowlist.check("HTTP server", client.getInetAddress())){
            client.close();
            client = null;
            continue;
          }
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
            } catch(IOException ignored){

            }
          }

          if(!mRunning || mSocket == null || mSocket.isClosed())
            break;

          System.errorLogging(e);
        }
      }

      Logger.debug("Server stopped.");
    }
    catch(IOException e){
      System.errorLogging(e);
    }
  }
}
