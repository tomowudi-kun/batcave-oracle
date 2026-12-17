package app.batcave.pocket;
import android.app.job.*;
import android.content.*;
import android.database.*;
import java.net.*;
import java.io.*;
import java.security.*;
import java.util.*;
import org.json.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;
public class Sync extends JobService{
 static final ExecutorService serial=Executors.newSingleThreadExecutor();
 static void schedule(Context c){
  JobInfo job=new JobInfo.Builder(171,new ComponentName(c,Sync.class)).setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPeriodic(900000).setPersisted(true).build();
  if(c.getSystemService(JobScheduler.class).schedule(job)!=JobScheduler.RESULT_SUCCESS)throw new IllegalStateException();
 }
 static boolean valid(String code)throws Exception{
  String[] x=code.split("[|]",-1);
  return x.length==4&&x[0].equals("BC1")&&Vault.hex(MessageDigest.getInstance("SHA-256").digest(x[1].getBytes(StandardCharsets.UTF_8))).equals("fd2155e0dff6f4c2d963f829a6c618b4e177a43e77e11e7fd1f0ac4739aa92fe")
   &&x[2].matches("sb_publishable_[A-Za-z0-9_-]{15,120}")&&x[3].matches("[a-f0-9]{64}");
 }
 static void send(String code,String ticket,String category,String content,long at)throws Exception{
  if(!valid(code))throw new IOException();
  String[] x=code.split("[|]");
  HttpURLConnection http=(HttpURLConnection)new URL(x[1]+"/rest/v1/rpc/pocket_drop_v1").openConnection();
  try{
   http.setConnectTimeout(10000);http.setReadTimeout(15000);http.setInstanceFollowRedirects(false);http.setUseCaches(false);
   http.setRequestMethod("POST");http.setDoOutput(true);http.setRequestProperty("Content-Type","application/json");http.setRequestProperty("apikey",x[2]);
   byte[] payload=new JSONObject().put("pair_key",x[3]).put("ticket_id",ticket).put("category",category).put("contents",content).put("stamp",at).toString().getBytes(StandardCharsets.UTF_8);
   http.setFixedLengthStreamingMode(payload.length);
   try(OutputStream o=http.getOutputStream()){o.write(payload);}
   if(http.getResponseCode()==400)throw new IllegalArgumentException();if(http.getResponseCode()!=200)throw new IOException();
   try(BufferedReader br=new BufferedReader(new InputStreamReader(http.getInputStream(),StandardCharsets.UTF_8))){
    JSONObject r=new JSONObject(br.readLine());
    if(category.equals("Ping")?!r.optString("state").equals("paired"):(!r.optString("state").equals("stored")||!ticket.equals(r.optString("ticket"))))throw new IOException();
   }
  }finally{http.disconnect();}
 }
 static void kick(Store db){serial.execute(()->drain(db));}
 static void drain(Store db){
  SharedPreferences p=db.prefs();String code=p.getString("pair","");
  if(code.isEmpty())return;
  try(Cursor rows=db.getReadableDatabase().rawQuery("SELECT id,category,body,at FROM items WHERE done=0 AND pending=1 ORDER BY at LIMIT 25",null)){
   while(rows.moveToNext()){
    if(!code.equals(p.getString("pair",""))||!p.getBoolean("enabled",false)||!p.getBoolean("auto",false))return;
    String id=rows.getString(0);
    try{
     send(code,UUID.nameUUIDFromBytes(id.getBytes(StandardCharsets.UTF_8)).toString(),rows.getString(1),rows.getString(2),rows.getLong(3));
     db.getWritableDatabase().execSQL("UPDATE items SET pending=0 WHERE id=?",new Object[]{id});
     p.edit().putLong("sent",System.currentTimeMillis()).apply();
    }catch(Exception ex){p.edit().putLong("failed",System.currentTimeMillis()).apply();if(ex instanceof IllegalArgumentException){db.getWritableDatabase().execSQL("UPDATE items SET pending=2 WHERE id=?",new Object[]{id});continue;}break;}
   }
  }
 }
 public boolean onStartJob(JobParameters job){serial.execute(()->{try{drain(Store.of(this));}finally{jobFinished(job,false);}});return true;}
 public boolean onStopJob(JobParameters job){return true;}
}
