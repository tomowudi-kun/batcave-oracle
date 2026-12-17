package app.batcave.pocket;
import android.app.*;
import android.content.*;
import android.os.*;
import android.graphics.*;
import android.database.*;
import android.net.Uri;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.util.*;
import java.nio.charset.StandardCharsets;
class Pocket {
 final Main a;final Store db;final SharedPreferences prefs;
 int offset;
 Pocket(Main host){a=host;db=a.db;prefs=db.prefs();}
 void task(java.util.concurrent.Callable<String> job){
  a.toast("Working…");
  new Thread(()->{String msg;
   try{msg=job.call();}catch(Exception e){msg="Not confirmed. Check file, pairing and connection.";}
   String done=msg;a.runOnUiThread(()->{if(done!=null&&!a.isDestroyed()){a.render();new AlertDialog.Builder(a).setMessage(done).setPositiveButton("OK",null).show();}});
  }).start();
 }
 void ask(String title,String hint,boolean secret,java.util.function.Consumer<String> action){
  EditText f=new EditText(a);f.setHint(hint);f.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
  if(secret)f.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
  new AlertDialog.Builder(a).setTitle(title).setView(f).setNegativeButton("Cancel",null).setPositiveButton("Continue",(d,w)->action.accept(f.getText().toString().trim())).show();
 }
 void send(String category,String contents,long at,String id){
  String pair=prefs.getString("pair","");
  if(pair.isEmpty()){a.toast("Pair first");return;}
  new AlertDialog.Builder(a).setTitle("Share with your private Batcave inbox?").setMessage(category.equals("Image")?"Send one resized JPEG preview without the original metadata. The original stays on the phone.":contents)
  .setNegativeButton("Cancel",null).setPositiveButton("Share",(d,w)->task(()->{
   if(!pair.equals(prefs.getString("pair","")))throw new IOException();
   Sync.send(pair,id,category,contents,at);return "Stored. Open Inbox in Batcave.";
  })).show();
 }
 void pick(int req,String type){a.startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(type),req);}
 void receive(int req,Uri u){
  if(u==null||!"content".equals(u.getScheme()))return;
  if(req==21)task(()->{try(InputStream in=a.getContentResolver().openInputStream(u)){return History.load(db,in);}});
  if(req==22)task(()->{
   ImageDecoder.Source src=ImageDecoder.createSource(a.getContentResolver(),u);
   Bitmap picture=ImageDecoder.decodeBitmap(src,(decoder,info,source)->{
    decoder.setAllocator(ImageDecoder.ALLOCATOR_SOFTWARE);
    int w=info.getSize().getWidth(),h=info.getSize().getHeight();double f=Math.min(1.0,960.0/Math.max(w,h));
    decoder.setTargetSize(Math.max(1,(int)(f*w)),Math.max(1,(int)(f*h)));
   });
   ByteArrayOutputStream out=new ByteArrayOutputStream();
   for(int q=83;q>=23;q-=10){out.reset();if(!picture.compress(Bitmap.CompressFormat.JPEG,q,out))throw new IOException();if(out.size()<148000)break;}
   if(out.size()>=148000)throw new IOException();
   String base=android.util.Base64.encodeToString(out.toByteArray(),android.util.Base64.NO_WRAP);
   a.runOnUiThread(()->{if(!a.isDestroyed())send("Image",base,System.currentTimeMillis(),UUID.randomUUID().toString());});return null;
  });
 }
 void history(int start,String query){
  ArrayList<String> labels=new ArrayList<>(),bodies=new ArrayList<>(),ids=new ArrayList<>(),kinds=new ArrayList<>();ArrayList<Long> times=new ArrayList<>();
  try(Cursor c=db.getReadableDatabase().rawQuery("SELECT id,at,category,sender,body FROM history WHERE instr(lower(body||' '||sender||' '||category),lower(?))>0 ORDER BY at DESC,id LIMIT 51 OFFSET ?",new String[]{query,""+start})){
   while(c.moveToNext()){
    if(ids.size()==50){labels.add("Next 50 →");break;}
    labels.add(a.time(c.getLong(1))+" · "+c.getString(2)+" · "+c.getString(3)+"\n"+c.getString(4));
    ids.add(c.getString(0));times.add(c.getLong(1));kinds.add(c.getString(2));bodies.add(c.getString(4));
   }
  }catch(Exception e){a.toast("Import an SMS XML backup first");return;}
  if(labels.isEmpty()){a.toast("No matching records");return;}
  new AlertDialog.Builder(a).setTitle("Local history · tap to review").setItems(labels.toArray(new String[0]),(d,i)->{
   if(i==50){history(start+50,query);return;}
   send(kinds.get(i),bodies.get(i),times.get(i),UUID.nameUUIDFromBytes(ids.get(i).getBytes(StandardCharsets.UTF_8)).toString());
  }).setNegativeButton("Close",null).show();
 }
 void draw(){
  boolean paired=!prefs.getString("pair","").isEmpty(),auto=prefs.getBoolean("auto",false);
  a.label("Files & private inbox",20,Main.MINT);
  a.button("Scan duplicates · back up · restore",()->a.startActivity(new Intent(a,Files.class)));
  a.label("Imported SMS matches stay on this device until you erase local history. Sharing is manual.",14,Main.WHITE);
  a.button("Import incoming SMS XML locally",()->pick(21,"*/*"));
  a.button("Search historical matches",()->ask("Search excerpts","Leave blank for all",false,q->history(0,q)));
  if(!paired)a.button("Pair with Command Center",()->ask("Pair your private inbox","Paste the key from Inbox",true,code->task(()->{
    Sync.send(code,UUID.randomUUID().toString(),"Ping","",System.currentTimeMillis());
    db.getWritableDatabase().execSQL("UPDATE items SET pending=0");prefs.edit().putString("pair",code).putBoolean("auto",false).apply();return "Paired. Automatic sharing is off until enabled.";
  })));
  if(paired){
   a.label("Paired · "+(auto?"Filtered alert sync enabled":"Manual sharing only")+"\nLast automatic upload · "+a.time(prefs.getLong("sent",0))+"\nLast failure · "+a.time(prefs.getLong("failed",0)),14,Main.WHITE);
   long rejected=android.database.DatabaseUtils.longForQuery(db.getReadableDatabase(),"SELECT COUNT(*) FROM items WHERE pending=2 AND done=0",null);
   if(rejected>0)a.label("Not uploaded · "+rejected+" matches. Review locally.",14,Main.WHITE);
   a.button(auto?"Pause auto-sync":"Enable filtered alert sync",()->{
    if(auto){prefs.edit().putBoolean("auto",false).apply();a.render();return;}
    new AlertDialog.Builder(a).setTitle("Sync new filtered alerts?").setMessage("New matches send up to 380 characters and time to your private Batcave inbox. Health and financial details may be included. Filters can miss codes. No automatic replies or calendar changes. Pending uploads may retry when resumed.")
     .setNegativeButton("Cancel",null).setPositiveButton("Enable",(d,w)->{
      try{Sync.schedule(a);prefs.edit().putBoolean("auto",true).putLong("since",System.currentTimeMillis()).apply();a.render();}catch(Exception e){a.toast("Could not schedule retry");}
     }).show();
   });
   a.button("Share a selected photo preview",()->pick(22,"image/*"));
   a.button("Share an HTTPS link",()->ask("Avoid sign-in and private access links","Paste one https:// link",false,url->{
    Uri u=Uri.parse(url);if(!"https".equals(u.getScheme())||u.getHost()==null||u.getUserInfo()!=null||url.length()>2000||url.matches(".*\\s+.*")){a.toast("Check link");return;}
    send("Link",url,System.currentTimeMillis(),UUID.randomUUID().toString());
   }));
   a.button("Forget phone pairing",()->{prefs.edit().remove("pair").putBoolean("auto",false).apply();a.getSystemService(android.app.job.JobScheduler.class).cancel(171);a.render();a.toast("Also tap Disconnect in the web inbox to revoke the key");});
  }
 }
}
