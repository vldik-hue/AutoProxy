import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.util.HexFormat;

/** Verify inherited bank settings before copying them into a newly signed APK. */
class VerifySupport {
    public static void main(String[] args) throws Exception {
        var factory=CertificateFactory.getInstance("X.509");
        var certificate=(X509Certificate)factory.generateCertificate(Files.newInputStream(Path.of(args[0])));
        var hash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
        if(!hash.equals("c06bee8cf3295472e225c65bc11ed81805daf22a4fe9d20ed7f1a74d4a956725")) throw new SecurityException("Unexpected support certificate");
        var verifier=Signature.getInstance("SHA256withRSA");
        verifier.initVerify(certificate.getPublicKey());
        verifier.update(Files.readAllBytes(Path.of(args[1])));
        if(!verifier.verify(Files.readAllBytes(Path.of(args[2])))) throw new SecurityException("Invalid inherited support signature");
        System.out.println("Inherited support configuration signature verified.");
    }
}
