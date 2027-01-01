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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Security;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * A cipher that {@link CipherFactory} makes from a password is the caller's, who can run it on one
 * message after the other. Some ciphers of Bouncy Castle read the bytes of their key again after
 * every message, so those bytes have to stay as they are for as long as the cipher is in use
 * <p>
 * Every password based cipher the JDK and Bouncy Castle offer is compared with one that is made
 * without this library and whose key nobody touches
 */
class ACipherOfAPasswordServesMoreThanOnceTest
{

	private static final char[] PROTECTION = ("throwaway-" + UUID.randomUUID()).toCharArray();

	private static final byte[] SALT = { 1, 2, 3, 4, 5, 6, 7, 8 };

	private static final int ITERATION_COUNT = 1000;

	private static final byte[] MESSAGE = "one message after the other"
		.getBytes(StandardCharsets.US_ASCII);

	@BeforeAll
	static void addBouncyCastle()
	{
		Security.addProvider(new BouncyCastleProvider());
	}

	/**
	 * The names of the password based ciphers that need no more than a password, a salt and an
	 * iteration count to open what they wrote
	 *
	 * @return the names
	 */
	static List<String> passwordBasedCiphers()
	{
		addBouncyCastle();
		return Security.getAlgorithms("Cipher").stream().filter(name -> name.startsWith("PBE"))
			.filter(ACipherOfAPasswordServesMoreThanOnceTest::opensWhatItWrote).sorted().toList();
	}

	private static boolean opensWhatItWrote(final String algorithm)
	{
		try
		{
			byte[] encrypted = cipherOfTheProvider(algorithm, Cipher.ENCRYPT_MODE).doFinal(MESSAGE);
			return Arrays.equals(MESSAGE,
				cipherOfTheProvider(algorithm, Cipher.DECRYPT_MODE).doFinal(encrypted));
		}
		catch (GeneralSecurityException needsMore)
		{
			return false;
		}
	}

	private static Cipher cipherOfTheProvider(final String algorithm, final int operationMode)
		throws GeneralSecurityException
	{
		SecretKey secretKey = SecretKeyFactory.getInstance(algorithm)
			.generateSecret(new PBEKeySpec(PROTECTION, SALT, ITERATION_COUNT));
		Cipher cipher = Cipher.getInstance(secretKey.getAlgorithm());
		cipher.init(operationMode, secretKey, new PBEParameterSpec(SALT, ITERATION_COUNT));
		return cipher;
	}

	@Test
	@DisplayName("the ciphers that read their key again are among those that are tried")
	void theCiphersThatReadTheirKeyAgainAreTried()
	{
		List<String> tried = passwordBasedCiphers();

		assertTrue(tried.containsAll(List.of("PBEWITHSHAAND128BITRC4", "PBEWITHSHAAND40BITRC4",
			"PBEWITHSHAANDTWOFISH-CBC", "PBEWITHMD5ANDDES")), () -> "only tried: " + tried);
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("passwordBasedCiphers")
	@DisplayName("the second and the third message are encrypted like the first")
	void everyMessageIsEncryptedWithTheKeyOfThePassword(final String algorithm) throws Exception
	{
		Cipher untouched = cipherOfTheProvider(algorithm, Cipher.ENCRYPT_MODE);

		Cipher cipher = CipherFactory.newCipher(PROTECTION, algorithm, SALT, ITERATION_COUNT,
			Cipher.ENCRYPT_MODE);

		for (String position : List.of("first", "second", "third"))
		{
			assertArrayEquals(untouched.doFinal(MESSAGE), cipher.doFinal(MESSAGE),
				() -> "the " + position + " message");
		}
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("passwordBasedCiphers")
	@DisplayName("one cipher opens one message after the other")
	void oneCipherOpensOneMessageAfterTheOther(final String algorithm) throws Exception
	{
		byte[] encrypted = cipherOfTheProvider(algorithm, Cipher.ENCRYPT_MODE).doFinal(MESSAGE);

		Cipher cipher = CipherFactory.newCipher(PROTECTION, algorithm, SALT, ITERATION_COUNT,
			Cipher.DECRYPT_MODE);

		assertArrayEquals(MESSAGE, cipher.doFinal(encrypted));
		assertArrayEquals(MESSAGE, cipher.doFinal(encrypted));
	}
}
