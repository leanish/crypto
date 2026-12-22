/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.crypto.BadPaddingException;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.Test;

class CipherEngineTest {

    private static final byte[] KEY = Keysets.material('k').substring(0, 32).getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PLAINTEXT = {1, 2, 3};
    private static final byte[] ASSOCIATED_DATA = {4, 5};

    private final KeyCipher cipher = JcaCipherEngine.create().forKey(KEY);

    @Test
    void understandsAnotherImplementationAndTheReverse() throws Exception {
        assertThat(bouncyCastle(false, cipher.seal(PLAINTEXT, ASSOCIATED_DATA))).isEqualTo(PLAINTEXT);

        byte[] nonceAndPlaintext = {9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 1, 2, 3};
        byte[] ciphertext = bouncyCastle(true, nonceAndPlaintext);
        byte[] body = Arrays.copyOf(nonceAndPlaintext, 12 + ciphertext.length);
        System.arraycopy(ciphertext, 0, body, 12, ciphertext.length);
        assertThat(cipher.open(body, ASSOCIATED_DATA)).isEqualTo(PLAINTEXT);
    }

    @Test
    void refusesWhatTheOtherImplementationRefuses() throws Exception {
        byte[] sealed = cipher.seal(PLAINTEXT, ASSOCIATED_DATA);
        for (int i = 0; i < sealed.length; i++) {
            byte[] altered = sealed.clone();
            altered[i] ^= 1;

            assertThatThrownBy(() -> cipher.open(altered, ASSOCIATED_DATA))
                    .isInstanceOf(AuthenticationFailedException.class);
            assertThatThrownBy(() -> bouncyCastle(false, altered)).isInstanceOf(InvalidCipherTextException.class);
        }
    }

    @Test
    void reportsProviderFailuresAsTheirOwn() {
        String token = Crypto.of(Keysets.of("a")).forPurpose("test").encrypt("abc");
        for (GeneralSecurityException failure : List.of(
                new BadPaddingException("SECRET"), new GeneralSecurityException("SECRET"))) {
            Encryptor encryptor = Crypto.of(Keysets.of("a"), Clock.systemUTC(),
                    Engines.failingAfterTheSelfTest(Engines.failingWith(failure))).forPurpose("test");

            assertThatIllegalStateException().isThrownBy(() -> encryptor.encrypt("abc"))
                    .withMessageContaining(failure.getClass().getName())
                    .withMessageNotContaining("SECRET").withNoCause();
            assertThatIllegalStateException().isThrownBy(() -> encryptor.decrypt(token))
                    .withMessageNotContaining("SECRET").withNoCause();
        }
    }

    @Test
    void onlyABadTagIsAFailedAuthentication() throws Exception {
        byte[] sealed = cipher.seal(PLAINTEXT, ASSOCIATED_DATA);
        KeyCipher badPadding = new JcaCipherEngine(() -> new byte[12], FailingCipher::create).forKey(KEY);

        assertThatThrownBy(() -> badPadding.open(sealed, ASSOCIATED_DATA)).isExactlyInstanceOf(BadPaddingException.class);
    }

    @Test
    void failsToStartWhenTheRuntimeDoesNotWork() {
        KeyCipher wrongAnswers = new KeyCipher() {
            @Override
            public byte[] seal(byte[] plaintext, byte[] associatedData) {
                return plaintext;
            }

            @Override
            public byte[] open(byte[] body, byte[] associatedData) {
                return body;
            }
        };
        KeyCipher wrongTags = new KeyCipher() {
            @Override
            public byte[] seal(byte[] plaintext, byte[] associatedData) {
                return plaintext;
            }

            @Override
            public byte[] open(byte[] body, byte[] associatedData) throws AuthenticationFailedException {
                throw new AuthenticationFailedException();
            }
        };

        for (KeyCipher broken : List.of(
                wrongAnswers, wrongTags, Engines.failingWith(new NoSuchAlgorithmException("SECRET")))) {
            assertThatIllegalStateException()
                    .isThrownBy(() -> Crypto.of(Keysets.of("a"), Clock.systemUTC(), material -> broken))
                    .withMessageContaining("self-test").withMessageNotContaining("SECRET").withNoCause();
        }
    }

    @Test
    void failsToStartWhenAKeyCannotBeUsed() {
        CipherEngine working = JcaCipherEngine.create();
        CipherEngine refusing = material -> {
            if (Engines.isSelfTest(material)) {
                return working.forKey(material);
            }
            throw new InvalidKeyException("SECRET");
        };

        assertThatIllegalStateException().isThrownBy(() -> Crypto.of(Keysets.of("a"), Clock.systemUTC(), refusing))
                .withMessageContaining("InvalidKeyException").withMessageNotContaining("SECRET").withNoCause();
    }

    @Test
    void doesNotEncryptWithTheKeysetsKeysWhenItStarts() {
        List<String> uses = new ArrayList<>();
        CipherEngine working = JcaCipherEngine.create();

        Crypto.of(Keysets.of("a", "b@2026-01-01T00:00:00Z"), Clock.systemUTC(), material -> {
            if (Engines.isSelfTest(material)) {
                return working.forKey(material);
            }
            uses.add("bound");
            return Engines.failingWith(new GeneralSecurityException("used"));
        });

        assertThat(uses).containsExactly("bound", "bound");
    }

    @Test
    void rejectsNulls() {
        Keyset keyset = Keysets.of("a");

        assertThatNullPointerException().isThrownBy(() -> Crypto.of(null));
        assertThatNullPointerException().isThrownBy(() -> Crypto.of(keyset, null));
        assertThatNullPointerException().isThrownBy(() -> Crypto.of(keyset).forPurpose(null));
        assertThatNullPointerException().isThrownBy(() -> Crypto.of(keyset).idsFor(null));
    }

    /** What follows the nonce, which is at the start of the input, sealed or opened without the JDK's cryptography. */
    private static byte[] bouncyCastle(boolean seal, byte[] input) throws InvalidCipherTextException {
        GCMModeCipher gcm = GCMBlockCipher.newInstance(AESEngine.newInstance());
        gcm.init(seal, new AEADParameters(
                new KeyParameter(KEY), 128, Arrays.copyOf(input, 12), ASSOCIATED_DATA));
        byte[] output = new byte[gcm.getOutputSize(input.length - 12)];
        int length = gcm.processBytes(input, 12, input.length - 12, output, 0);
        length += gcm.doFinal(output, length);
        return Arrays.copyOf(output, length);
    }
}
