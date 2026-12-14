package dev.saif.relay;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/** AES-256-GCM for signing secrets at rest. A stored value is the nonce, then the ciphertext. */
@Component
class SecretBox {
  private static final int NONCE_BYTES = 12;

  private final SecureRandom random = new SecureRandom();
  private final SecretKeySpec key;

  SecretBox(RelayProperties properties) {
    key = new SecretKeySpec(Base64.getDecoder().decode(properties.masterKey()), "AES");
  }

  String newSecret() {
    byte[] bytes = new byte[32];
    random.nextBytes(bytes);
    return "whsec_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  /** The endpoint id is authenticated too, so a sealed secret cannot be moved to another row. */
  byte[] seal(byte[] plain, byte[] context) {
    byte[] nonce = new byte[NONCE_BYTES];
    random.nextBytes(nonce);
    byte[] sealed = run(Cipher.ENCRYPT_MODE, nonce, plain, context);
    byte[] out = Arrays.copyOf(nonce, NONCE_BYTES + sealed.length);
    System.arraycopy(sealed, 0, out, NONCE_BYTES, sealed.length);
    return out;
  }

  byte[] open(byte[] stored, byte[] context) {
    byte[] nonce = Arrays.copyOf(stored, NONCE_BYTES);
    return run(
        Cipher.DECRYPT_MODE,
        nonce,
        Arrays.copyOfRange(stored, NONCE_BYTES, stored.length),
        context);
  }

  private byte[] run(int mode, byte[] nonce, byte[] input, byte[] context) {
    try {
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(mode, key, new GCMParameterSpec(128, nonce));
      cipher.updateAAD(context);
      return cipher.doFinal(input);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("secret could not be processed", e);
    }
  }
}
