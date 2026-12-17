package app.batcave.pocket;
import java.io.*;
import java.util.*;
import java.security.*;
import java.nio.ByteBuffer;
import javax.crypto.*;
import javax.crypto.spec.*;
public class Vault {
 public interface Source { InputStream open() throws Exception; }
 public static class Item {
  String name,hash; long size;
  Source source;
  Item(String n,Source s){name=n;source=s;}
  void scan()throws Exception{
   MessageDigest md=MessageDigest.getInstance("SHA-256");size=0;
   try(InputStream in=source.open()){byte[] b=new byte[65536];int n;while((n=in.read(b))!=-1){md.update(b,0,n);size+=n;}}
   hash=hex(md.digest());
  }
 }
 static String hex(byte[] bytes){StringBuilder t=new StringBuilder();for(byte b:bytes)t.append(String.format(Locale.ROOT,"%02x",b&255));return t.toString();}
 static final int BLOCK=512*1024;
 static final int MAGIC=0x42435631;
 static class Blocks {
  SecretKeySpec key;long count=0;
  Blocks(char[] pass,byte[] salt)throws Exception{
   if(pass.length<14)throw new IOException("Use 14 or more characters");
   PBEKeySpec spec=new PBEKeySpec(pass,salt,600000,256);
   try{key=new SecretKeySpec(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(),"AES");}finally{spec.clearPassword();}
  }
  byte[] crypt(int mode,byte[] b,int n)throws Exception{
   Cipher c=Cipher.getInstance("AES/GCM/NoPadding");
   c.init(mode,key,new GCMParameterSpec(128,ByteBuffer.allocate(12).putInt(MAGIC).putLong(count++).array()));
   return c.doFinal(b,0,n);
  }
  void put(DataOutputStream out,byte[] b,int n)throws Exception{
   byte[] enc=crypt(Cipher.ENCRYPT_MODE,b,n);out.writeInt(enc.length);out.write(enc);
  }
  byte[] get(DataInputStream in)throws Exception{
   int len=in.readInt();if(len<16||len>BLOCK+16)throw new IOException();
   byte[] enc=new byte[len];in.readFully(enc);return crypt(Cipher.DECRYPT_MODE,enc,len);
  }
 }
 static List<Item> unique(List<Item> all){
  LinkedHashMap<String,Item> keys=new LinkedHashMap<>();
  for(Item f:all){if(f.hash==null)throw new IllegalStateException();if(!keys.containsKey(f.hash))keys.put(f.hash,f);}
  return new ArrayList<>(keys.values());
 }
 static void write(List<Item> files,OutputStream target,char[] pass)throws Exception{
  DataOutputStream out=new DataOutputStream(target);byte[] salt=new byte[24];new SecureRandom().nextBytes(salt);out.writeInt(MAGIC);out.write(salt);
  Blocks b=new Blocks(pass,salt);byte[] buf=new byte[BLOCK];
  for(Item f:unique(files)){
   ByteArrayOutputStream arr=new ByteArrayOutputStream();DataOutputStream meta=new DataOutputStream(arr);
   meta.writeUTF(f.name);meta.writeUTF(f.hash);meta.writeLong(f.size);
   b.put(out,arr.toByteArray(),arr.size());
   MessageDigest md=MessageDigest.getInstance("SHA-256");
   try(InputStream in=f.source.open()){
    int n;while((n=in.read(buf))!=-1)if(n>0){md.update(buf,0,n);b.put(out,buf,n);}
   }
   if(!hex(md.digest()).equals(f.hash))throw new IOException("Source changed");
   b.put(out,buf,0);
  }
  b.put(out,buf,0);out.flush();
 }
 static List<Item> read(InputStream raw,char[] pass,int selected,OutputStream target)throws Exception{
  DataInputStream in=new DataInputStream(raw);
  if(in.readInt()!=MAGIC)throw new IOException();
  byte[] salt=new byte[24];in.readFully(salt);Blocks b=new Blocks(pass,salt);
  List<Item> found=new ArrayList<>();
  while(true){
   byte[] m=b.get(in);
   if(m.length==0){if(in.read()!=-1||found.isEmpty()||selected>=found.size())throw new IOException();return found;}
   DataInputStream meta=new DataInputStream(new ByteArrayInputStream(m));
   Item f=new Item(meta.readUTF(),null);f.hash=meta.readUTF();f.size=meta.readLong();
   if(f.size<0||meta.read()!=-1||found.size()>=50000)throw new IOException();
   MessageDigest md=MessageDigest.getInstance("SHA-256");long total=0;
   while(true){byte[] block=b.get(in);if(block.length==0)break;total+=block.length;md.update(block);if(total>f.size)throw new IOException();if(selected==found.size())target.write(block);}
   if(total!=f.size||!hex(md.digest()).equals(f.hash))throw new IOException();
   found.add(f);
  }
 }
}
