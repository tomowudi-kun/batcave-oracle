package app.batcave.pocket;
import android.content.*;
import android.database.*;
import android.database.sqlite.*;
import android.app.*;
import android.os.*;
import java.util.*;
class Store extends SQLiteOpenHelper {
 static final long DAY=86400000L;
 private static Store instance;
 static synchronized Store of(Context c){if(instance==null)instance=new Store(c.getApplicationContext());return instance;}
 private final Context app;
 Store(Context c){super(c,"review.db",null,1);app=c;}
 public void onCreate(SQLiteDatabase db){db.execSQL("CREATE TABLE items(id TEXT PRIMARY KEY, at INTEGER, category TEXT, sender TEXT, body TEXT, done INTEGER DEFAULT 0,pending INTEGER DEFAULT 0)");}
 public void onUpgrade(SQLiteDatabase d,int a,int b){}
 SharedPreferences prefs(){return app.getSharedPreferences("controls",0);}
 synchronized int add(String sender,String raw,long at){
  String kind=Filter.kind(raw);if(kind==null)return -1;
  long now=System.currentTimeMillis();if(at<now-30*DAY||at>now+DAY)return -1;
  SQLiteDatabase d=getWritableDatabase();prune();
  ContentValues v=new ContentValues();v.put("id",Filter.id(sender,raw,at));v.put("at",at);
  v.put("category",kind);v.put("sender",Filter.excerpt(sender));v.put("body",Filter.excerpt(raw));
  boolean send=prefs().getBoolean("auto",false)&&!sender.equals("Manual • pasted")&&at>=prefs().getLong("since",Long.MAX_VALUE);v.put("pending",send?1:0);long row=d.insertWithOnConflict("items",null,v,SQLiteDatabase.CONFLICT_IGNORE);
  if(row<0)return 0;if(send)Sync.kick(this);notifyPending();return 1;
 }
 void prune(){getWritableDatabase().delete("items","at<?",new String[]{""+(System.currentTimeMillis()-30*DAY)});}
 Cursor rows(){prune();return getReadableDatabase().rawQuery("SELECT id,at,category,sender,body FROM items WHERE done=0 ORDER BY at DESC LIMIT 80",null);}
 void closeItem(String id){
  getWritableDatabase().execSQL("UPDATE items SET done=1,pending=0,body='',sender='' WHERE id=?",new Object[]{id});notifyPending();
 }
 void clearItems(){getWritableDatabase().delete("items",null,null);notifyPending();}
 void notifyPending(){
  NotificationManager nm=app.getSystemService(NotificationManager.class);
  long count=DatabaseUtils.longForQuery(getReadableDatabase(),"SELECT COUNT(*) FROM items WHERE done=0",null);
  if(count==0||!prefs().getBoolean("enabled",false)){nm.cancel(7);return;}
  nm.createNotificationChannel(new NotificationChannel("review","Pending reviews",NotificationManager.IMPORTANCE_DEFAULT));
  if(!nm.areNotificationsEnabled())return;
  PendingIntent pi=PendingIntent.getActivity(app,0,new Intent(app,Main.class),PendingIntent.FLAG_IMMUTABLE|PendingIntent.FLAG_UPDATE_CURRENT);
  Notification n=new Notification.Builder(app,"review").setSmallIcon(android.R.drawable.ic_dialog_info).setContentTitle("Batcave Pocket").setContentText("Pending reviews · "+count).setContentIntent(pi).setVisibility(Notification.VISIBILITY_SECRET).setOngoing(true).build();
  try{nm.notify(7,n);}catch(SecurityException ignored){}
 }
}
