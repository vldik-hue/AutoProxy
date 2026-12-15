import java.nio.file.*;
import java.io.*;
import java.security.*;
import java.util.*;

/** Signs public payment configuration; private keys/passwords are read only locally. */
class SignSupport {
    public static void main(String[] args) throws Exception {
        var env=System.getenv();
        char[] store=env.get("AUTOPROXY_STORE_PASSWORD").toCharArray();
        char[] password=env.getOrDefault("AUTOPROXY_KEY_PASSWORD",env.get("AUTOPROXY_STORE_PASSWORD")).toCharArray();
        try {
            var ks=KeyStore.getInstance("JKS");
            try(var stream=Files.newInputStream(Path.of(env.get("AUTOPROXY_KEYSTORE")))) { ks.load(stream,store); }
            String alias=env.getOrDefault("AUTOPROXY_KEY_ALIAS","autoproxy");
            var key=(PrivateKey)ks.getKey(alias,password);
            var cert=ks.getCertificate(alias);
            byte[] payload=System.in.readAllBytes();
            var sign=Signature.getInstance("SHA256withRSA"); sign.initSign(key); sign.update(payload); byte[] signature=sign.sign();
            var verify=Signature.getInstance("SHA256withRSA"); verify.initVerify(cert); verify.update(payload);
            if(!verify.verify(signature)) throw new SecurityException("Signature verification failed");
            System.out.println(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded())));
            System.out.println(Base64.getEncoder().encodeToString(signature));
        } finally { Arrays.fill(store,'\0'); Arrays.fill(password,'\0'); }
    }
}
