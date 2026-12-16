package org.csploit.android.plugins.mitm.hijacker;

import android.graphics.Bitmap;

import org.csploit.android.core.System;
import org.csploit.android.net.http.RequestParser;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.HttpCookie;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

public class Session
{
  private static final long MAX_SESSION_FILE_SIZE = 10L * 1024 * 1024;
  private static final int MAX_COOKIES = 4096;
  private static final int MAX_LINE_LENGTH = 8192;

  public Bitmap mPicture = null;
  public String mUserName = null;
  public boolean mInited = false;
  public boolean mHTTPS = false;
  public String mAddress = "";
  public String mDomain = "";
  public String mUserAgent = "";
  public HashMap<String, HttpCookie> mCookies = null;

  public Session(){
    mCookies = new HashMap<String, HttpCookie>();
  }

  public String getFileName(){
    String name = mDomain + "-" + (mUserName != null ? mUserName : mAddress);
    return name.replaceAll("[ .\\\\/:*?\"<>|\\\\/:*?\"<>|]", "-");
  }

  public String save(String sessionName) throws IOException {
    // Sanitized basename, canonical path directly inside the storage dir.
    File file = System.resolveSessionFile(sessionName, ".dhs");
    StringBuilder builder = new StringBuilder();
    String buffer = null;

    builder.append( System.SESSION_MAGIC + "\n");

    builder.append(mUserName == null ? "null" : mUserName).append("\n");
    builder.append(mHTTPS).append("\n");
    builder.append(mAddress).append("\n");
    builder.append(mDomain).append("\n");
    builder.append(mUserAgent).append("\n");
    builder.append(mCookies == null ? 0 : mCookies.size()).append("\n");

    if(mCookies != null){
      for(HttpCookie cookie : mCookies.values()){
        builder
          .append(cookie.getName()).append( "=" ).append(cookie.getValue())
          .append( "; domain=").append(cookie.getDomain())
          .append( "; path=/" )
          .append( mHTTPS ? ";secure" : "" )
          .append("\n");
      }
    }

    buffer = builder.toString();

    try(GZIPOutputStream gzip =
          new GZIPOutputStream(new FileOutputStream(file))){
      gzip.write(buffer.getBytes());
    }
    org.csploit.android.core.PrivateFiles.setOwnerOnly(file);

    return file.getPath();
  }

  private static String decodeLine( BufferedReader reader ) throws IOException {
    String line = reader.readLine();

    if(line == null)
      return null;

    if(line.length() > MAX_LINE_LENGTH)
      throw new IOException("Hijacker session file line exceeds the maximum length of "
        + MAX_LINE_LENGTH + " characters.");

    return line.equals("null") ? null : line;
  }

  private static boolean decodeBoolean( BufferedReader reader ) throws IOException {
    String line = decodeLine(reader);

    return line != null && Boolean.parseBoolean(line);
  }

  private static int decodeInteger( BufferedReader reader ) throws IOException {
    String line = decodeLine(reader);

    if(line == null)
      throw new IOException("Truncated hijacker session file: missing integer value.");

    try
    {
      return Integer.parseInt(line.trim());
    }
    catch( NumberFormatException e )
    {
      throw new IOException("Invalid hijacker session file: not a number: '" + line + "'.");
    }
  }

  public static Session load(String filename) throws Exception{
    Session session;
    File file = System.resolveExistingSessionFile(filename, ".dhs");

    if(!file.isFile() || file.length() == 0)
      throw new Exception(filename + " does not exists or is empty.");

    if(file.length() > MAX_SESSION_FILE_SIZE)
      throw new Exception(filename + " exceeds the maximum session file size of "
        + MAX_SESSION_FILE_SIZE + " bytes.");

    BufferedReader reader = null;

    // begin decoding procedure
    try
    {
      reader = System.newSessionReader(new InputStreamReader(
        new GZIPInputStream(new FileInputStream(file))));

      String line = reader.readLine();
      if(line == null || !line.equals(System.SESSION_MAGIC))
        throw new Exception("Not a cSploit hijacker session file.");

      session = new Session();

      session.mUserName  = decodeLine( reader );
      session.mHTTPS     = decodeBoolean( reader );
      session.mAddress   = decodeLine( reader );
      session.mDomain    = decodeLine( reader );
      session.mUserAgent = decodeLine( reader );

      int ncookies = decodeInteger( reader );

      if(ncookies < 0 || ncookies > MAX_COOKIES)
        throw new Exception("Invalid hijacker session file: cookie count " + ncookies
          + " is outside the allowed range 0.." + MAX_COOKIES + ".");

      for( int i = 0; i < ncookies; i++ ) {
        String cookieLine = reader.readLine();

        if(cookieLine == null)
          throw new Exception("Truncated hijacker session file: missing cookie "
            + i + " of " + ncookies + ".");

        if(cookieLine.length() > MAX_LINE_LENGTH)
          throw new Exception("Invalid hijacker session file: cookie line exceeds "
            + MAX_LINE_LENGTH + " characters.");

        ArrayList<HttpCookie> cookies = RequestParser.parseRawCookie(cookieLine);
        if(cookies != null){
          for (HttpCookie cookie : cookies) {
            session.mCookies.put(cookie.getName(), cookie);

            if(session.mCookies.size() > MAX_COOKIES)
              throw new Exception("Invalid hijacker session file: more than "
                + MAX_COOKIES + " cookies.");
          }
        }
      }
    }
    finally{
      if(reader != null){
        try{
          reader.close();
        }
        catch(IOException e){
          // nothing useful to do while already finishing the load
        }
      }
    }

    return session;
  }
}
