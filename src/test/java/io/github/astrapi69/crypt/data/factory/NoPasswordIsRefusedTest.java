/**
 * The MIT License
 *
 * Copyright (C) 2015 Asterios Raptis
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
 * LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
 * OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package io.github.astrapi69.crypt.data.factory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.UUID;
import java.util.stream.Stream;

import javax.crypto.Cipher;

import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.compound.CompoundAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.api.key.KeySize;
import io.github.astrapi69.crypt.data.key.reader.EncryptedPrivateKeyReader;
import io.github.astrapi69.crypt.data.key.writer.EncryptedPrivateKeyWriter;
import io.github.astrapi69.crypt.data.model.CryptModel;

/**
 * A call that is given no password ends with that reason, whether it takes the password as a
 * {@link String} or as an array of characters. No other password takes its place, and neither does
 * the empty one
 */
// the methods that take a password as text are tested for as long as they are there
@SuppressWarnings("deprecation")
class NoPasswordIsRefusedTest
{

	private static final String NONE = null;

	private static final char[] NO_CHARACTERS = null;

	private static final byte[] SALT = new byte[8];

	private static final int ITERATIONS = 1000;

	private static final CompoundAlgorithm ALGORITHM = CompoundAlgorithm.PBE_WITH_MD5_AND_DES;

	static Stream<Arguments> callsWithoutAPassword() throws Exception
	{
		byte[] protectedKey = EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(KeyPairFactory
			.newKeyPair(KeyPairGeneratorAlgorithm.RSA, KeySize.KEYSIZE_2048).getPrivate(),
			UUID.randomUUID().toString().toCharArray());
		CryptModel<Cipher, String, String> model = CryptModel.<Cipher, String, String> builder()
			.algorithm(ALGORITHM).salt(SALT).iterationCount(ITERATIONS)
			.operationMode(Cipher.ENCRYPT_MODE).build();

		return Stream.of(call("a key specification", () -> KeySpecFactory.newPBEKeySpec(NONE)),
			call("a key specification with a salt",
				() -> KeySpecFactory.newPBEKeySpec(NONE, SALT, ITERATIONS)),
			call("a cipher",
				() -> CipherFactory.newCipher(NONE, ALGORITHM.getAlgorithm(), SALT, ITERATIONS,
					Cipher.ENCRYPT_MODE)),
			call("a cipher from a model without a key", () -> CipherFactory.newCipher(model)),
			call("a key specification from characters",
				() -> KeySpecFactory.newPBEKeySpec(NO_CHARACTERS)),
			call("a cipher from characters",
				() -> CipherFactory.newCipher(NO_CHARACTERS, ALGORITHM.getAlgorithm(), SALT,
					ITERATIONS, Cipher.ENCRYPT_MODE)),
			call("a password based cipher",
				() -> CipherFactory.newPBECipher(NO_CHARACTERS, Cipher.ENCRYPT_MODE,
					ALGORITHM.getAlgorithm(), SALT, ITERATIONS)),
			call("a password based cipher with the fixed salt",
				() -> CipherFactory.newPBECipher(NO_CHARACTERS, Cipher.ENCRYPT_MODE,
					ALGORITHM.getAlgorithm())),
			call("a password based cipher from text",
				() -> CipherFactory.newPBECipher(NONE, ALGORITHM.getAlgorithm(), SALT, ITERATIONS,
					Cipher.ENCRYPT_MODE)),
			call("a secret key",
				() -> SecretKeyFactoryExtensions.newSecretKey(NO_CHARACTERS,
					ALGORITHM.getAlgorithm())),
			call("a protected private key",
				() -> EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(protectedKey,
					NONE)),
			call("a protected private key of a named algorithm",
				() -> EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(protectedKey, NONE,
					KeyPairGeneratorAlgorithm.RSA.getAlgorithm())));
	}

	private static Arguments call(final String name, final Executable withoutAPassword)
	{
		return Arguments.of(name, withoutAPassword);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("callsWithoutAPassword")
	void aCallWithoutAPassword_isRefused(final String name, final Executable withoutAPassword)
	{
		assertEquals("a password is required",
			assertThrows(NullPointerException.class, withoutAPassword).getMessage());
	}
}
