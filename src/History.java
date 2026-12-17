package app.batcave.pocket;
import java.io.*;
import java.util.*;
import android.util.Xml;
import org.xmlpull.v1.XmlPullParser;
import android.database.sqlite.SQLiteDatabase;
class History {
 static String load(Store db,InputStream in)throws Exception{
  XmlPullParser x=Xml.newPullParser();
  x.setFeature("http://xmlpull.org/v1/doc/features.html#process-docdecl",false);
  x.setInput(in,null);
  int n=0,add=0,other=0;
  SQLiteDatabase w=db.getWritableDatabase();
  w.execSQL("CREATE TABLE IF NOT EXISTS history(id TEXT PRIMARY KEY,at INTEGER,category TEXT,sender TEXT,body TEXT)");
  for(int event=x.nextToken();event!=XmlPullParser.END_DOCUMENT;event=x.nextToken()){
   if(event==XmlPullParser.DOCDECL)throw new IOException();
   if(event!=XmlPullParser.START_TAG)continue;
   if(x.getDepth()==1&&!"smses".equals(x.getName()))throw new IOException();
   if(x.getDepth()!=2)continue;
   if(!"sms".equals(x.getName())||!"1".equals(x.getAttributeValue(null,"type"))){other++;continue;}
   String text=x.getAttributeValue(null,"body"),from=x.getAttributeValue(null,"address"),date=x.getAttributeValue(null,"date");
   n++;if(from==null||date==null||text==null||text.length()>12000)continue;
   long ms;try{ms=Long.parseLong(date);}catch(NumberFormatException e){continue;}
   if(ms<=0||ms>System.currentTimeMillis()+86400000L)continue;
   String kind=Filter.kind(text);
   if(kind==null)continue;
   android.content.ContentValues v=new android.content.ContentValues();
   v.put("id",Filter.id(from,text,ms));v.put("at",ms);v.put("category",kind);v.put("sender",Filter.excerpt(from));v.put("body",Filter.excerpt(text));
   if(w.insertWithOnConflict("history",null,v,SQLiteDatabase.CONFLICT_IGNORE)>=0)add++;
  }
  return n+" incoming SMS scanned · "+add+" new matches · "+other+" outgoing or non-SMS skipped. Local only.";
 }
}
