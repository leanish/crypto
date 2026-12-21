/*
 * Copyright (c) 2026 Leandro Aguiar
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */
package io.github.leanish.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PublicApiTest {

    @ParameterizedTest
    @ValueSource(classes = {
        CryptoException.class, KeyConfigurationException.class, MalformedTokenException.class,
        UnknownKeyException.class, DecryptionException.class
    })
    void onlyTheLibraryRaisesItsExceptions(Class<?> type) {
        assertThat(type).isPublic();
        assertThat(type.getDeclaredConstructors()).isNotEmpty().allSatisfy(constructor -> assertThat(
                constructor.getModifiers() & (Modifier.PUBLIC | Modifier.PROTECTED | Modifier.PRIVATE)).isZero());
    }

    @Test
    void theNonceCannotBeChosen() {
        List<Class<?>> engineTypes = List.of(
                CipherEngine.class, KeyCipher.class, JcaCipherEngine.class, JcaCipherEngine.CipherFactory.class);

        assertThat(engineTypes).allSatisfy(type -> assertThat(type).isPackagePrivate());
        for (Class<?> type : List.of(
                Crypto.class, Encryptor.class, IdGenerator.class, Keyset.class, Digests.class)) {
            assertThat(type.getConstructors()).isEmpty();
            assertThat(Stream.of(type.getMethods()).flatMap(PublicApiTest::types)).doesNotContainAnyElementsOf(engineTypes);
            assertThat(Stream.of(type.getDeclaredConstructors()).map(Constructor::getModifiers))
                    .noneMatch(Modifier::isPublic);
        }
    }

    private static Stream<Class<?>> types(Method method) {
        return Stream.concat(Stream.of(method.getReturnType()), Stream.of(method.getParameterTypes()));
    }
}
