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
package io.github.astrapi69.crypt.data.key;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.Provider;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.SecretKeyFactorySpi;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.compound.CompoundAlgorithm;
import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.data.factory.CipherFactory;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.crypt.data.factory.SecretKeyFactoryExtensions;
import io.github.astrapi69.crypt.data.key.reader.EncryptedPrivateKeyReader;
import io.github.astrapi69.crypt.data.key.writer.EncryptedPrivateKeyWriter;
import io.github.astrapi69.crypt.data.model.CryptModel;

/**
 * A key specification holds a copy of the password it is made from, and so does the key the JDK
 * derives for a password based cipher. Where this library makes them only on the way to something
 * else, it overwrites them once they are not needed any more, and the specification also when no
 * key could be made: whoever overwrites its own characters would otherwise leave the copies behind
 * <p>
 * They are seen through a provider in front of the others, which notes every specification it is
 * given and every key it hands out, and lets the JDK's own provider make the key
 */
// the methods that take a password as text are tested for as long as they are there
@SuppressWarnings("deprecation")
class TheCopyOfAPasswordIsOverwrittenTest
{

	private static final String JDK_PROVIDER = "SunJCE";

	private static final byte[] SALT = { 1, 2, 3, 4, 5, 6, 7, 8 };

	private static KeyPair keyPair;

	private static byte[] protectedKey;

	private static final char[] PROTECTION = ("throwaway-" + UUID.randomUUID()).toCharArray();

	private NotingProvider notingProvider;

	@BeforeAll
	static void protectAKey() throws Exception
	{
		Security.addProvider(new BouncyCastleProvider());
		keyPair = KeyPairFactory.newKeyPair(KeyPairGeneratorAlgorithm.RSA, 2048);
		protectedKey = EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(keyPair.getPrivate(),
			PROTECTION);
	}

	@BeforeEach
	void noteEverySpecification()
	{
		notingProvider = new NotingProvider();
		Security.insertProviderAt(notingProvider, 1);
	}

	@AfterEach
	void noteNoLonger()
	{
		Security.removeProvider(notingProvider.getName());
	}

	static Stream<Derivation> derivations()
	{
		String algorithm = CompoundAlgorithm.PBE_WITH_MD5_AND_DES.getAlgorithm();
		return Stream.of(
			new Derivation("a cipher of a password as characters",
				() -> CipherFactory.newCipher(PROTECTION, algorithm, SALT, 1000,
					Cipher.ENCRYPT_MODE)),
			new Derivation("a cipher of a password as a String",
				() -> CipherFactory.newCipher(new String(PROTECTION), algorithm, SALT, 1000,
					Cipher.ENCRYPT_MODE)),
			new Derivation("a password based cipher",
				() -> CipherFactory.newPBECipher(PROTECTION, Cipher.ENCRYPT_MODE, algorithm, SALT,
					1000)),
			new Derivation("a cipher of a model",
				() -> CipherFactory.newCipher(CryptModel.<Cipher, String, String> builder()
					.key(new String(PROTECTION)).algorithm(CompoundAlgorithm.PBE_WITH_MD5_AND_DES)
					.salt(SALT).iterationCount(1000).operationMode(Cipher.ENCRYPT_MODE).build())),
			new Derivation("the protection of a private key",
				() -> EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(keyPair.getPrivate(),
					PROTECTION)),
			new Derivation("reading a private key",
				() -> EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(protectedKey,
					PROTECTION)),
			new Derivation("reading a private key with a String",
				() -> EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(protectedKey,
					new String(PROTECTION), "RSA")),
			new Derivation("reading a private key with the writer", () -> EncryptedPrivateKeyWriter
				.getPasswordProtectedPrivateKey(protectedKey, PROTECTION)));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("derivations")
	@DisplayName("the specification and the key are overwritten when they are used")
	void theSpecificationAndTheKeyAreOverwritten(final Derivation derivation) throws Exception
	{
		derivation.call().run();

		assertTheSpecificationIsOverwritten();
		assertEquals(1, notingProvider.handedOut.size());
		assertTrue(notingProvider.handedOut.get(0).isDestroyed(),
			"the key still holds the password");
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("derivations")
	@DisplayName("the specification is overwritten when no key can be made")
	void theSpecificationIsOverwrittenWhenNoKeyCanBeMade(final Derivation derivation)
	{
		notingProvider.refusesEverySpecification = true;

		assertThrows(Refusal.class, () -> derivation.call().run());

		assertTheSpecificationIsOverwritten();
	}

	@Test
	@DisplayName("a key that is handed to the caller stays, only the specification is overwritten")
	void aKeyForTheCallerStays() throws Exception
	{
		SecretKey secretKey = SecretKeyFactoryExtensions.newSecretKey(PROTECTION,
			CompoundAlgorithm.PBE_WITH_MD5_AND_DES.getAlgorithm());

		assertTheSpecificationIsOverwritten();
		assertFalse(secretKey.isDestroyed());
		assertArrayEquals(new String(PROTECTION).getBytes(StandardCharsets.US_ASCII),
			secretKey.getEncoded());
	}

	@Test
	@DisplayName("a provider whose keys cannot be destroyed serves as before")
	void aKeyThatCannotBeDestroyedServesAsBefore() throws Exception
	{
		notingProvider.keysCannotBeDestroyed = true;

		byte[] protectedAgain = EncryptedPrivateKeyWriter
			.encryptPrivateKeyWithPassword(keyPair.getPrivate(), PROTECTION);

		assertFalse(notingProvider.handedOut.get(0).isDestroyed());
		assertEquals(keyPair.getPrivate(),
			EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(protectedAgain, PROTECTION));
	}

	private void assertTheSpecificationIsOverwritten()
	{
		assertEquals(1, notingProvider.noted.size());
		assertThrows(IllegalStateException.class, () -> notingProvider.noted.get(0).getPassword(),
			"the specification still holds the password");
	}

	/**
	 * Something that derives a key from a password
	 *
	 * @param name
	 *            what is derived
	 * @param call
	 *            the call that derives it
	 */
	record Derivation(String name, Call call) {
		@Override
		public String toString()
		{
			return name;
		}
	}

	/**
	 * Ends the derivation of a key. An exception would not: the JDK asks the next provider then,
	 * which makes the key
	 */
	private static final class Refusal extends Error
	{
		private static final long serialVersionUID = 1L;
	}

	/** A call that may fail */
	@FunctionalInterface
	interface Call
	{
		void run() throws Exception;
	}

	/** Notes the specifications and the keys of the two algorithms the cases use */
	private static final class NotingProvider extends Provider
	{
		private static final long serialVersionUID = 1L;

		private final transient List<PBEKeySpec> noted = new ArrayList<>();

		private final transient List<SecretKey> handedOut = new ArrayList<>();

		private boolean refusesEverySpecification;

		private boolean keysCannotBeDestroyed;

		NotingProvider()
		{
			super("Noting", "1", "notes the key specifications it is given and the keys it makes");
			for (CompoundAlgorithm algorithm : List.of(CompoundAlgorithm.PBE_WITH_MD5_AND_DES,
				CompoundAlgorithm.PBE_WITH_SHA1_AND_DES_EDE))
			{
				putService(new NotingService(this, algorithm.getAlgorithm()));
			}
		}
	}

	/** Hands out the noting factory for one algorithm */
	private static final class NotingService extends Provider.Service
	{
		private final NotingProvider noting;

		NotingService(final NotingProvider provider, final String algorithm)
		{
			super(provider, "SecretKeyFactory", algorithm, NotingFactory.class.getName(), null,
				null);
			noting = provider;
		}

		@Override
		public Object newInstance(final Object constructorParameter)
		{
			return new NotingFactory(noting, getAlgorithm());
		}
	}

	/** Notes the specification and lets the JDK's own factory make the key */
	private static final class NotingFactory extends SecretKeyFactorySpi
	{
		private final NotingProvider noting;

		private final String algorithm;

		NotingFactory(final NotingProvider noting, final String algorithm)
		{
			this.noting = noting;
			this.algorithm = algorithm;
		}

		@Override
		protected SecretKey engineGenerateSecret(final KeySpec keySpec)
			throws InvalidKeySpecException
		{
			noting.noted.add((PBEKeySpec)keySpec);
			if (noting.refusesEverySpecification)
			{
				throw new Refusal();
			}
			SecretKey secretKey = ofTheJdk().generateSecret(keySpec);
			SecretKey handedOut = noting.keysCannotBeDestroyed
				? new SecretKeySpec(secretKey.getEncoded(), algorithm)
				: secretKey;
			noting.handedOut.add(handedOut);
			return handedOut;
		}

		@Override
		protected KeySpec engineGetKeySpec(final SecretKey key, final Class<?> keySpec)
			throws InvalidKeySpecException
		{
			return ofTheJdk().getKeySpec(key, keySpec);
		}

		@Override
		protected SecretKey engineTranslateKey(final SecretKey key) throws InvalidKeyException
		{
			return ofTheJdk().translateKey(key);
		}

		private SecretKeyFactory ofTheJdk()
		{
			try
			{
				return SecretKeyFactory.getInstance(algorithm, JDK_PROVIDER);
			}
			catch (GeneralSecurityException notThere)
			{
				throw new IllegalStateException(notThere);
			}
		}
	}
}
