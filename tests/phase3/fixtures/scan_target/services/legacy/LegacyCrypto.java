package legacy;

import javax.crypto.Cipher;
import java.security.interfaces.RSAPrivateKey;

public class LegacyCrypto {
    public static Cipher createCipher() throws Exception {
        return Cipher.getInstance("RSA/ECB/PKCS1Padding");
    }
}
