package app.batcave.pocket;
import android.app.*;
import android.os.*;
import android.view.*;
import android.content.*;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;
import android.widget.*;
import android.text.InputType;
import java.io.*;
import java.util.*;
public class Files extends Activity {
 TextView status;boolean working;
 Set<Uri> originals=new HashSet<>();
 List<Vault.Item> scanned=new ArrayList<>(),verified=new ArrayList<>();
 Uri archive;int selected;char[] secret;
 interface Job {String go()throws Exception;}
 void report(String s){status.setText(s);}
 void work(Job job){
  working=true;report("Working… Keep this screen open.");
  new Thread(()->{
   try{String result=job.go();runOnUiThread(()->report(result));}
   catch(Exception e){runOnUiThread(()->report("Not verified. Check the source, passphrase and available storage. Keep originals. Any partial destination is unusable."));}
   finally{runOnUiThread(()->working=false);}
  }).start();
 }
 void button(LinearLayout root,String label,Runnable action){
  Button b=new Button(this);b.setText(label);b.setAllCaps(false);root.addView(b);b.setOnClickListener(v->{if(!working)action.run();});
 }
 public void onCreate(Bundle b){
  super.onCreate(b);getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE|WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
  ScrollView sv=new ScrollView(this);LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(35,110,35,150);sv.addView(root);setContentView(sv);
  TextView t=new TextView(this);t.setText("Pixel file vault\n\nSelect batches of files. No originals are removed. One copy per SHA-256 is backed up, using the first filename. Folder structure and alternate names are not saved. Use a separate destination and keep the passphrase elsewhere. It cannot be reset.");root.addView(t);
  button(root,"1   Select files and scan",()->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_ALLOW_MULTIPLE,true),10));
  button(root,"2   Save encrypted backup",()->{
   if(scanned.isEmpty()){report("Select files first.");return;}
   password(true,p->{secret=p;create("Pocket-"+System.currentTimeMillis()+".bcv",11);});
  });
  button(root,"3   Verify or open a backup",()->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),12));
  button(root,"4   Restore a copy",()->{
   if(verified.isEmpty()){report("Verify a backup first.");return;}
   String[] list=new String[verified.size()];for(int i=0;i<list.length;i++){Vault.Item f=verified.get(i);list[i]=f.name+" · "+f.size+" bytes · "+f.hash.substring(0,10);}
   new AlertDialog.Builder(this).setTitle("Restore as a new file").setItems(list,(d,j)->{selected=j;create("Restored-"+verified.get(j).name.replaceAll("[^A-Za-z0-9._ -]","_"),13);}).show();
  });
  status=new TextView(this);status.setTextIsSelectable(true);status.setPadding(6,20,6,12);root.addView(status);
 }
 interface Use {void accept(char[] chars);}
 void password(boolean confirm,Use use){
  LinearLayout l=new LinearLayout(this);l.setOrientation(LinearLayout.VERTICAL);
  EditText a=new EditText(this),b=new EditText(this);
  for(EditText x:new EditText[]{a,b}){x.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);x.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);}
  a.setHint("Passphrase · at least 14 characters");b.setHint("Repeat passphrase");l.addView(a);if(confirm)l.addView(b);
  new AlertDialog.Builder(this).setTitle("Private backup").setView(l).setNegativeButton("Cancel",null).setPositiveButton("Continue",(dialog,w)->{
   String s=a.getText().toString();if(s.length()<14||confirm&&!s.equals(b.getText().toString())){report("Passphrase short or mismatched.");return;}
   use.accept(s.toCharArray());
  }).show();
 }
 void create(String name,int req){startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/octet-stream").addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,name),req);}
 InputStream open(Uri u)throws Exception{return new BufferedInputStream(Objects.requireNonNull(getContentResolver().openInputStream(u)));}
 OutputStream output(Uri u)throws Exception{return new BufferedOutputStream(Objects.requireNonNull(getContentResolver().openOutputStream(u,"w")));}
 String name(Uri u){
  try(Cursor c=getContentResolver().query(u,new String[]{OpenableColumns.DISPLAY_NAME},null,null,null)){if(c!=null&&c.moveToFirst()&&c.getString(0)!=null)return c.getString(0);}
  return "file";
 }
 protected void onActivityResult(int req,int result,Intent data){
  super.onActivityResult(req,result,data);
  if(result!=RESULT_OK||data==null){wipe();return;}
  Uri uri=data.getData();
  if(req==10){
   Set<Uri> uris=new LinkedHashSet<>();if(uri!=null)uris.add(uri);
   ClipData clips=data.getClipData();if(clips!=null)for(int i=0;i<clips.getItemCount();i++)uris.add(clips.getItemAt(i).getUri());
   originals.addAll(uris);scanned.clear();work(()->{
    List<Vault.Item> tmp=new ArrayList<>();Map<String,String> first=new HashMap<>();long bytes=0;StringBuilder duplicates=new StringBuilder();
    if(uris.size()>5000)throw new IOException();
    for(Uri u:uris){
     if(!"content".equals(u.getScheme()))throw new IOException();
     Vault.Item f=new Vault.Item(name(u),()->open(u));f.scan();tmp.add(f);
     if(first.containsKey(f.hash)){bytes+=f.size;if(duplicates.length()<30000)duplicates.append("\n").append(f.name).append(" matches ").append(first.get(f.hash)).append(" · ").append(f.size).append(" bytes");}
     else first.put(f.hash,f.name);
    }
    scanned=tmp;return tmp.size()+" selected · "+first.size()+" unique · "+(tmp.size()-first.size())+" duplicates\n"+bytes+" redundant bytes. Nothing deleted."+duplicates;
   });return;
  }
  if(uri==null||!"content".equals(uri.getScheme())){wipe();return;}
  if((req==11||req==13)&&(originals.contains(uri)||uri.equals(archive))){wipe();report("Choose a new output file.");return;}
  if(req==11&&secret!=null&&!scanned.isEmpty()){
   char[] pass=secret;secret=null;
   work(()->{
    try{
     try(OutputStream out=output(uri)){Vault.write(scanned,out,pass);}
     try(InputStream in=open(uri)){
      List<Vault.Item> check=Vault.read(in,pass,-1,null),src=Vault.unique(scanned);
      if(check.size()!=src.size())throw new IOException();
      for(int i=0;i<src.size();i++)if(!check.get(i).hash.equals(src.get(i).hash))throw new IOException();
      return "Read-back verified · "+check.size()+" unique files. Reopen from the backup destination and test a restore before any cleanup.";
     }
    }finally{Arrays.fill(pass,'\0');}
   });
  }else if(req==12){
   verified.clear();password(false,pass->work(()->{
    try(InputStream in=open(uri)){verified=Vault.read(in,pass,-1,null);archive=uri;return "Verified · "+verified.size()+" files. Select Restore to retrieve one.";}
    finally{Arrays.fill(pass,'\0');}
   }));
  }else if(req==13&&archive!=null&&!archive.equals(uri)&&selected<verified.size()){
   Vault.Item expected=verified.get(selected);
   password(false,pass->work(()->{
    try{
     try(InputStream in=open(archive);OutputStream out=output(uri)){List<Vault.Item> actual=Vault.read(in,pass,selected,out);if(!actual.get(selected).hash.equals(expected.hash))throw new IOException();}
     Vault.Item f=new Vault.Item("copy",()->open(uri));f.scan();if(!f.hash.equals(expected.hash))throw new IOException();
     return "Restored copy verified · "+expected.name;
    }finally{Arrays.fill(pass,'\0');}
   }));
  }else report("Session expired. Select the files again.");
 }
 void wipe(){if(secret!=null)Arrays.fill(secret,'\0');secret=null;}
 protected void onDestroy(){wipe();super.onDestroy();}
}
