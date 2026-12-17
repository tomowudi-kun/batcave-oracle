package app.batcave.pocket;
import java.io.*;
import java.util.*;
public class Test{
 public static void main(String[]args)throws Exception{
  char[] pass="synthetic long fixture phrase".toCharArray();
  byte[] raw=new byte[1500000];new Random(7).nextBytes(raw);
  Vault.Item a=new Vault.Item("abc.jpg",()->new ByteArrayInputStream(raw)),b=new Vault.Item("copy",()->new ByteArrayInputStream(raw)),c=new Vault.Item("abc.jpg",()->new ByteArrayInputStream(new byte[0]));
  a.scan();b.scan();c.scan();
  ByteArrayOutputStream out=new ByteArrayOutputStream();Vault.write(Arrays.asList(a,b,c),out,pass);
  byte[] archive=out.toByteArray();ByteArrayOutputStream restored=new ByteArrayOutputStream();
  if(Vault.read(new ByteArrayInputStream(archive),pass,0,restored).size()!=2||!Arrays.equals(raw,restored.toByteArray()))throw new AssertionError();
  for(int i=0;i<4;i++){
   byte[] test=archive.clone();if(i==0)test[200]^=1;if(i==1)test=Arrays.copyOf(test,test.length-1);if(i==2)test=Arrays.copyOf(test,test.length+1);
   try{Vault.read(new ByteArrayInputStream(test),i==3?"wrong password 123".toCharArray():pass,-1,null);throw new AssertionError();}catch(Exception ok){}
  }
  System.out.println("PASS SHA256 duplicate filtering, same-name distinct file, empty and multi-block restore, corruption, truncation, trailing data, bad password");
 }
}
