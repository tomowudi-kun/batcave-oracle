package app.batcave.pocket;
import java.text.Normalizer;
import java.util.Locale;
import java.util.regex.Pattern;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
public class Filter {
 static String tidy(String s){return Normalizer.normalize(s,Normalizer.Form.NFKC).replaceAll("\\p{Cf}","").replaceAll("\\s+"," ").trim();}
 static boolean has(String s,String p){return Pattern.compile("\\b(?:"+p+")\\b").matcher(s).find();}
 static String kind(String raw){
  if(raw==null||raw.length()>12000)return null;
  String s=tidy(raw).toLowerCase(Locale.ROOT);
  if(s.isEmpty()||has(s,"otp|code|verification|passcode|password|pin|two.factor|authentication|do not share|never share|one.time|2fa|login|log in|sign.in|mfa|cvv|security key|social security|ssn"))return null;
  if(has(s,"cancel(?:led|ed|lation|ling|ing)?|called off"))return "Cancellation";
  if(has(s,"reschedul\\w*|postpon\\w*|moved (?:to|from)|new time|new date|time changed|running late|delayed|changed to|change of time"))return "Change";
  if(has(s,"appointments?|appt|visits?|meetings?|scheduled|therapy|reservation|doctor|check.in|dentist|consultation|arrive by|see you (?:on|at|tomorrow)"))return "Appointment";
  if(has(s,"alert|bills?|billing|warning|refill|prescription|ready for pick.?up|payment|invoice|balance|due|overdue|reminder|urgent|deadline|delivery|outage|action required|respond|confirm|reply|call back|please call|please bring|please complete|school closed|fraud|suspicious|renewal|expires|cita|recordatorio|vencimiento"))return "Alert";
  return null;
 }
 static String excerpt(String raw){
  String s=tidy(raw).replaceAll("(?i)(https?://|www\\.)\\S+","[link]").replaceAll("(?<!\\d)(?:\\+?1[ .-]?)?\\(?\\d{3}\\)?[ .-]?\\d{3}[ .-]?\\d{4}(?!\\d)","[phone]").replaceAll("\\d{4,}","[number]");
  return s.length()>380?s.substring(0,380)+"…":s;
 }
 static String id(String sender,String raw,long timestamp){
  try{
   byte[] bytes=MessageDigest.getInstance("SHA-256").digest((tidy(sender)+"\n"+tidy(raw)+"\n"+timestamp).getBytes(StandardCharsets.UTF_8));
   StringBuilder s=new StringBuilder();for(byte b:bytes)s.append(String.format(Locale.ROOT,"%02x",b&255));return s.toString();
  }catch(Exception e){throw new IllegalStateException(e);}
 }
 public static void main(String[] args){
  String[][] tests={{"Physical therapy visit tomorrow 10-11 please confirm","Appointment"},{"Your appt moved to Friday","Change"},{"Your appointment was canceled","Cancellation"},{"Rx ready for pickup","Alert"},{"Balance due tomorrow","Alert"},{"Your bill is ready","Alert"},{"verification code 778922 payment",null},{"OTP 1234 alert",null},{"confirm security code 0904",null},{"Hey how are you?",null},{"Reminder: dentist at 2","Appointment"},{"Your visit is cancelled","Cancellation"}};
  for(String[] t:tests)if(!java.util.Objects.equals(kind(t[0]),t[1]))throw new AssertionError(t[0]);
  if(!id("a","t",1).equals(id("a","t",1))||id("a","t",1).equals(id("a","t",2))||id("a","t",1).equals(id("b","t",1)))throw new AssertionError();
  if(excerpt("Call 555-222-3333 https://example.com").contains("555")||excerpt("www.example.com").contains("example"))throw new AssertionError();
  System.out.println("PASS 12 routing cases, repeat identity, sender/time separation, URL and phone masking");
 }
}
