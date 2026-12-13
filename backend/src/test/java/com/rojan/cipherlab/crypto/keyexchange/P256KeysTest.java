package com.rojan.cipherlab.crypto.keyexchange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import com.rojan.cipherlab.common.InvalidRequestException;

class P256KeysTest {

    private static final byte[] MESSAGE = "cipherlab-session-v1|transcript".getBytes(StandardCharsets.UTF_8);

    private static KeyPair ecKeyPair(String curve) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static String sign(KeyPair keyPair, byte[] message) throws GeneralSecurityException {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(message);
        return b64(signer.sign());
    }

    @Test
    @DisplayName("a P-256 SubjectPublicKeyInfo parses and passes the curve check")
    void acceptsP256() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        var parsed = P256Keys.parseSpkiBase64(b64(keyPair.getPublic().getEncoded()));
        assertEquals(keyPair.getPublic(), parsed);
        assertTrue(P256Keys.isNistP256(parsed.getParams()));
    }

    @Test
    @DisplayName("an EC key on another curve (P-384) is rejected with INVALID_KEY")
    void rejectsOtherCurve() throws Exception {
        byte[] p384 = ecKeyPair("secp384r1").getPublic().getEncoded();
        var ex = assertThrows(InvalidRequestException.class, () -> P256Keys.parseSpki(p384));
        assertEquals("INVALID_KEY", ex.getCode());
        assertTrue(ex.getMessage().contains("P-256"));
    }

    @Test
    @DisplayName("a non-EC key (RSA) is rejected with INVALID_KEY")
    void rejectsRsaKey() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        byte[] der = rsa.generateKeyPair().getPublic().getEncoded();
        var ex = assertThrows(InvalidRequestException.class, () -> P256Keys.parseSpki(der));
        assertEquals("INVALID_KEY", ex.getCode());
    }

    @Test
    @DisplayName("garbage DER and invalid Base64 both fail closed with INVALID_KEY")
    void rejectsMalformedInput() {
        var badDer = assertThrows(InvalidRequestException.class,
                () -> P256Keys.parseSpki(new byte[] {1, 2, 3, 4}));
        assertEquals("INVALID_KEY", badDer.getCode());

        var badBase64 = assertThrows(InvalidRequestException.class,
                () -> P256Keys.parseSpkiBase64("not base64 !!"));
        assertEquals("INVALID_KEY", badBase64.getCode());
        assertTrue(badBase64.getMessage().contains("Base64"));
    }

    @Test
    @DisplayName("verifies: valid signature passes, tampered message or wrong key fails")
    void verifiesSignatures() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        String publicKey = b64(keyPair.getPublic().getEncoded());
        String signature = sign(keyPair, MESSAGE);

        assertTrue(P256Keys.verifies(publicKey, MESSAGE, signature));

        byte[] tampered = MESSAGE.clone();
        tampered[tampered.length - 1] ^= 1;
        assertFalse(P256Keys.verifies(publicKey, tampered, signature));

        String otherKey = b64(ecKeyPair("secp256r1").getPublic().getEncoded());
        assertFalse(P256Keys.verifies(otherKey, MESSAGE, signature));
    }

    @Test
    @DisplayName("verifies never throws: malformed key, signature, or off-curve key return false")
    void verifiesFailsClosedWithoutThrowing() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        String publicKey = b64(keyPair.getPublic().getEncoded());
        String signature = sign(keyPair, MESSAGE);

        assertFalse(P256Keys.verifies("%%%", MESSAGE, signature), "bad key Base64");
        assertFalse(P256Keys.verifies(publicKey, MESSAGE, "%%%"), "bad signature Base64");
        assertFalse(P256Keys.verifies(publicKey, MESSAGE, b64(new byte[] {0x30, 0x01, 0x00})),
                "unparseable DER signature");

        KeyPair p384 = ecKeyPair("secp384r1");
        assertFalse(P256Keys.verifies(b64(p384.getPublic().getEncoded()), MESSAGE, sign(p384, MESSAGE)),
                "a correct signature from a P-384 key is still refused");
    }
}
