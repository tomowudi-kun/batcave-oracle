package app.batcave.alerts;
import android.app.Notification;
import android.service.notification.*;
import android.os.*;
public class Listener extends NotificationListenerService {
 static volatile Listener live;
 public void onListenerConnected(){super.onListenerConnected();live=this;rescan();}
 public void onListenerDisconnected(){live=null;super.onListenerDisconnected();}
 public void onDestroy(){if(live==this)live=null;super.onDestroy();}
 void rescan(){
  Store store=Store.of(this);if(!store.prefs().getBoolean("enabled",false))return;
  try{
   StatusBarNotification[] notes=getActiveNotifications();
   if(notes==null)return;
   for(StatusBarNotification n:notes)onNotificationPosted(n);
   store.prefs().edit().putLong("scan",System.currentTimeMillis()).apply();
  }catch(RuntimeException e){store.prefs().edit().putLong("error",System.currentTimeMillis()).apply();}
 }
 @Override public void onNotificationPosted(StatusBarNotification sb){
  if(sb==null||!"com.google.android.apps.messaging".equals(sb.getPackageName()))return;
  Store store=Store.of(this);if(!store.prefs().getBoolean("enabled",false))return;
  try{
   Notification note=sb.getNotification();
   if((note.flags&Notification.FLAG_GROUP_SUMMARY)!=0)return;
   Bundle x=note.extras;
   String title=String.valueOf(x.getCharSequence(Notification.EXTRA_TITLE,"Messages"));
   Parcelable[] list=x.getParcelableArray(Notification.EXTRA_MESSAGES);
   if(list!=null&&list.length>0){
    for(Notification.MessagingStyle.Message m:Notification.MessagingStyle.Message.getMessagesFromBundleArray(list)){
     if(m.getText()==null||m.getSenderPerson()==null)continue;
     CharSequence name=m.getSenderPerson().getName();
     store.add(name==null?title:name.toString(),m.getText().toString(),m.getTimestamp()>0?m.getTimestamp():sb.getPostTime());
    }
   }else{
    CharSequence text=x.getCharSequence(Notification.EXTRA_BIG_TEXT);
    if(text==null)text=x.getCharSequence(Notification.EXTRA_TEXT);
    if(text!=null)store.add(title,text.toString(),sb.getPostTime());
   }
   store.prefs().edit().putLong("seen",System.currentTimeMillis()).apply();
  }catch(RuntimeException e){store.prefs().edit().putLong("error",System.currentTimeMillis()).apply();}
 }
}
