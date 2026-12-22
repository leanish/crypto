/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.CipherSpi;

/** A cipher that fails with a {@link BadPaddingException} which doesn't mean that the tag is wrong. */
public final class FailingCipher extends CipherSpi {

    static Cipher create() throws GeneralSecurityException {
        return Cipher.getInstance("AES/GCM/NoPadding", new FailingProvider());
    }

    @Override
    protected byte[] engineDoFinal(byte[] input, int offset, int length) throws BadPaddingException {
        throw new BadPaddingException("the hardware failed");
    }

    @Override
    protected int engineDoFinal(byte[] input, int offset, int length, byte[] output, int outputOffset)
            throws BadPaddingException {
        throw new BadPaddingException("the hardware failed");
    }

    @Override
    protected void engineInit(int mode, Key key, SecureRandom random) { }

    @Override
    protected void engineInit(int mode, Key key, AlgorithmParameterSpec parameters, SecureRandom random) { }

    @Override
    protected void engineInit(int mode, Key key, AlgorithmParameters parameters, SecureRandom random) { }

    @Override
    protected void engineUpdateAAD(byte[] input, int offset, int length) { }

    @Override
    protected byte[] engineUpdate(byte[] input, int offset, int length) {
        return new byte[0];
    }

    @Override
    protected int engineUpdate(byte[] input, int offset, int length, byte[] output, int outputOffset) {
        return 0;
    }

    @Override
    protected void engineSetMode(String mode) { }

    @Override
    protected void engineSetPadding(String padding) { }

    @Override
    protected int engineGetBlockSize() {
        return 16;
    }

    @Override
    protected int engineGetOutputSize(int inputLength) {
        return inputLength;
    }

    @Override
    protected byte[] engineGetIV() {
        return new byte[12];
    }

    @Override
    protected AlgorithmParameters engineGetParameters() {
        throw new UnsupportedOperationException();
    }

    private static final class FailingProvider extends Provider {

        private static final long serialVersionUID = 1L;

        FailingProvider() {
            super("Failing", "1", "Fails");
            put("Cipher.AES/GCM/NoPadding", FailingCipher.class.getName());
        }
    }
}
