rule prevent_Abyss_Ransomware
{
   meta:
      description = "Looks for strings that are found in the sample malware Linux.Agent which is a data stealer from Contagio Dump"
      author = "Tanner Davis"
      date = "2025-10-21"
      reference = "https://contagiodump.blogspot.com/2016/08/linuxagent-malware-sample-data-stealer.html"
      sha256 = "d507119f6684c2d978129542f632346774fa2e96cf76fa77f377d130463e9c2c"
   
   strings:
      //Ransom negotiations
      $s1 = "We are the Abyss"
      $s2 = ".README_TO_RESTORE"
      $s3 = "File Locked:%s PID:%d"
      $s4 = "Total Crypted: %d"
      $s6 = "libcrypto.so not found"
      //privilege-manipulation and attack cmds
      $p1 = "kill -9 %d"
      $p2 = "esxcli vm process kill -t=soft/hard/force -w=%d"
      $p3 = "error lock_exclusively:%s owner pid:%d"
      //persistence crypto-implementation, toolkit
      $f1 = "EVP_EncryptInit_ex"
      $f2 = "AES_cbc_encrypt"
      $f3 = "expand 32-byte k"
      $f4 = "ChaCha20 for x86_64, CRYPTOGRAMS"
      // Windows adaptations to the malware
      $e1 = "ADVAPI32.dll"
      $e2 = "IsvalidCodePage"
      $e3 = "RmStartSession"
      $e4 = "your data has been stolen"
      $e5 = "torproject.org"
      $e6 = "http://jqlcrn2fsfvxlngdq53rqyrwtwfrulup74xyle54bsvo3l2kgpeeijid.onion/x89yk54gGqjJ8ZAduh5dioah01TXRA"
      $e7 = "RmEndSession"
      

   condition:
      filesize < 20MB and
      ((1 of ($s*) and 1 of ($f*)) or (1 of ($s*) and 1 of ($p*)) or 1 of ($e*))
}
