package app.batcave.pocket;
import android.app.*;
import android.os.*;
import android.widget.*;
import android.view.*;
import android.content.*;
import android.provider.*;
import android.net.Uri;
import android.database.Cursor;
import java.text.DateFormat;
public class Main extends Activity {
 Pocket pocket; Store db; LinearLayout root;
 static final int MINT=0xffadf4c2,WHITE=0xffe7f6eb;
 @Override public void onCreate(Bundle state){
  super.onCreate(state);getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
  db=Store.of(this);pocket=new Pocket(this);ScrollView scroll=new ScrollView(this);
  scroll.setBackgroundColor(0xff0c201a);root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);
  root.setPadding(35,105,35,140);scroll.addView(root);setContentView(scroll);
 }
 protected void onActivityResult(int req,int result,Intent data){super.onActivityResult(req,result,data);if(result==RESULT_OK&&data!=null)pocket.receive(req,data.getData());}
 public void onResume(){super.onResume();render();}
 TextView label(String s,int size,int color){
  TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(color);t.setPadding(6,15,6,12);root.addView(t);return t;
 }
 void button(String title,Runnable run){
  Button b=new Button(this);b.setText(title);b.setAllCaps(false);b.setOnClickListener(v->run.run());root.addView(b);
 }
 void open(Intent intent){try{startActivity(intent);}catch(ActivityNotFoundException | SecurityException e){toast("No compatible app found");}}
 void toast(String t){Toast.makeText(this,t,Toast.LENGTH_LONG).show();}
 String time(long ms){return ms==0?"None recorded":DateFormat.getDateTimeInstance(DateFormat.SHORT,DateFormat.SHORT).format(ms);}
 void render(){
  root.removeAllViews();
  SharedPreferences p=db.prefs();boolean enabled=p.getBoolean("enabled",false);
  label("BATCAVE   /   PIXEL",13,MINT);label("Messages review",28,WHITE);
  label(!enabled?"Paused":Listener.live==null?"Waiting for notification access or reconnect":"Listening to Google Messages notifications",16,MINT);
  label("Last notification observed · "+time(p.getLong("seen",0))+"\nActive notifications scanned · "+time(p.getLong("scan",0))+"\nLast processing error · "+time(p.getLong("error",0)),13,WHITE);
  label("Android notification access is broad. Only Google Messages is processed. Hidden, muted, dismissed or redacted texts can be missed. Review recent conversations after gaps. Local excerpts expire on cleanup after 30 days.",14,WHITE);
  button(enabled?"Pause capture":"Enable local review",()->{
   p.edit().putBoolean("enabled",!enabled).apply();
   if(!enabled){
    if(Listener.live==null)open(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS));
    else Listener.live.rescan();
   }
   render();
  });
  button("Notification access settings",()->open(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)));
  if(Build.VERSION.SDK_INT>=33&&!getSystemService(NotificationManager.class).areNotificationsEnabled())
   button("Allow private count reminders",()->requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS},9));
  button("Refresh active notifications",()->{if(Listener.live!=null&&enabled)Listener.live.rescan();else toast("Enable review and notification access first");render();});
  pocket.draw();
  button("Review missed text",()->{
   EditText text=new EditText(this);text.setHint("Paste one message, without codes");text.setMinLines(2);text.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
   new AlertDialog.Builder(this).setTitle("Local review").setView(text).setNegativeButton("Cancel",null)
   .setPositiveButton("Filter",(d,w)->{int n=db.add("Manual • pasted",text.getText().toString(),System.currentTimeMillis()/86400000L*86400000L);toast(n>0?"Saved for review":n==0?"Already reviewed today":"No match or sensitive text excluded");render();}).show();
  });
  button("Pause and erase queue",()->new AlertDialog.Builder(this).setMessage("Erase local history, pairing, reviews and duplicate history? Source messages stay on your phone.").setNegativeButton("Cancel",null).setPositiveButton("Erase",(d,w)->{p.edit().clear().apply();db.clearItems();db.getWritableDatabase().execSQL("DROP TABLE IF EXISTS history");render();}).show());
  try(Cursor c=db.rows()){
   label("Pending · "+c.getCount(),21,MINT);
   label("Copy uses the displayed excerpt. Add to calendar opens an editor with a short title. Choose the date and time before saving.",14,WHITE);
   while(c.moveToNext()){
    String key=c.getString(0),kind=c.getString(2),sender=c.getString(3),body=c.getString(4);
    label(kind+" · "+(sender.equals("Manual • pasted")?"Pasted manually":time(c.getLong(1))),15,MINT);
    label(sender+"\n"+body,16,WHITE);
    button("Copy message",()->{
     try{
      ClipData clip=ClipData.newPlainText("Message",body);
      PersistableBundle extras=new PersistableBundle();
      extras.putBoolean("android.content.extra.IS_SENSITIVE",true);
      clip.getDescription().setExtras(extras);
      getSystemService(android.content.ClipboardManager.class).setPrimaryClip(clip);
      toast("Displayed message copied");
     }catch(RuntimeException e){toast("Could not copy. Open Google Messages to copy the original.");}
    });
    button("Add to calendar",()->{
     String title=body.toLowerCase(java.util.Locale.ROOT).matches("(?s).*\\b(bill|invoice|balance|payment|overdue)\\b.*")?"Check bill":kind.equals("Appointment")?"Appointment":"Review reminder";
     open(new Intent(Intent.ACTION_INSERT,CalendarContract.Events.CONTENT_URI).putExtra(CalendarContract.Events.TITLE,title));
    });
    final long observed=c.getLong(1);
    button("Push to Scheduler",()->{
     final String pair=p.getString("pair","");
     if(pair.isEmpty()){toast("Pair with Command Center first");return;}
     final String ticket=java.util.UUID.nameUUIDFromBytes(key.getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString();
     new AlertDialog.Builder(this).setTitle("Push to Scheduler?")
      .setMessage("Only this excerpt, category and message time go to your private Batcave Inbox and Agenda. No calendar event or sharing.\n\n"+body)
      .setNegativeButton("Cancel",null)
      .setPositiveButton("Push",(dialog,which)->pocket.task(()->{
       if(!pair.equals(p.getString("pair","")))return "Pairing changed. Nothing sent.";
       try{Sync.send(pair,ticket,kind,body,observed);}
       catch(IllegalArgumentException rejected){return "Not accepted. Check pairing and sensitive text. No event created.";}
       catch(Exception ex){return "Delivery unconfirmed. Check Agenda before retrying. Retrying this item uses the same receipt.";}
       return "Scheduler received this reminder · "+ticket.substring(0,8)+"\nOpen Agenda → Refresh alerts. Previously reviewed items remain in Inbox. No event created.";
      })).show();
    });
    button("Open Google Messages",()->{
     Intent i=getPackageManager().getLaunchIntentForPackage("com.google.android.apps.messaging");
     if(i!=null)open(i);else toast("Open Google Messages to check the original");
    });
    button("Mark reviewed",()->new AlertDialog.Builder(this).setMessage("Remove this excerpt from the review queue? This makes no calendar changes.").setNegativeButton("Keep",null).setPositiveButton("Reviewed",(d,w)->{db.closeItem(key);render();}).show());
   }
  }
  db.notifyPending();
 }
}
