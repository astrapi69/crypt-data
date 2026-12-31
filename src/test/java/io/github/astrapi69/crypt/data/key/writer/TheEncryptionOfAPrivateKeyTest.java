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
package io.github.astrapi69.crypt.data.key.writer;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.security.Security;
import java.security.Signature;
import java.security.spec.InvalidKeySpecException;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;

import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCS12PBEParams;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.Arrays;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.crypt.data.key.reader.EncryptedPrivateKeyReader;

/**
 * What stands between a private key and somebody who has its file but not its password: the
 * encryption {@link EncryptedPrivateKeyWriter} names in the file, read back out of the file itself
 */
class TheEncryptionOfAPrivateKeyTest
{

	private static PrivateKey rsaKey;

	private final char[] password = ("throwaway-" + UUID.randomUUID()).toCharArray();

	@BeforeAll
	static void registerBouncyCastleAndMakeAKey() throws Exception
	{
		Security.addProvider(new BouncyCastleProvider());
		rsaKey = KeyPairFactory.newKeyPair(KeyPairGeneratorAlgorithm.RSA, 2048).getPrivate();
	}

	@Test
	@DisplayName("AES-256 encrypts the key, with 600000 rounds of PBKDF2 and HMAC-SHA256 between it and the password")
	void aPrivateKey_isEncryptedBehindASlowDerivation() throws Exception
	{
		PBES2Parameters encryption = encryptionOf(
			EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(rsaKey, password));

		assertEquals(PKCSObjectIdentifiers.id_PBKDF2,
			encryption.getKeyDerivationFunc().getAlgorithm());
		PBKDF2Params derivation = derivationOf(encryption);
		assertAll(() -> assertEquals(BigInteger.valueOf(600_000), derivation.getIterationCount()),
			() -> assertEquals(PKCSObjectIdentifiers.id_hmacWithSHA256,
				derivation.getPrf().getAlgorithm()),
			() -> assertEquals(16, derivation.getSalt().length),
			() -> assertEquals(NISTObjectIdentifiers.id_aes256_CBC,
				encryption.getEncryptionScheme().getAlgorithm()));
	}

	@Test
	@DisplayName("one key and one password give another salt and another first block each time")
	void twoFilesOfOneKey_haveNothingRandomInCommon() throws Exception
	{
		PBES2Parameters first = encryptionOf(
			EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(rsaKey, password));
		PBES2Parameters second = encryptionOf(
			EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(rsaKey, password));

		assertFalse(Arrays.areEqual(derivationOf(first).getSalt(), derivationOf(second).getSalt()));
		assertFalse(Arrays.areEqual(firstBlockOf(first), firstBlockOf(second)));
	}

	@Test
	@DisplayName("the salt and the first block are two draws of the secure random of the platform")
	void whatIsRandomInAFile_comesFromTheSecureRandom() throws Exception
	{
		NotedRandom.DRAWN.clear();
		Provider noting = new NotingProvider();
		Security.insertProviderAt(noting, 1);
		byte[] written;
		try
		{
			written = EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(rsaKey, password);
		}
		finally
		{
			Security.removeProvider(noting.getName());
		}

		PBES2Parameters encryption = encryptionOf(written);
		byte[] salt = derivationOf(encryption).getSalt();
		byte[] firstBlock = firstBlockOf(encryption);
		assertTrue(NotedRandom.gave(salt), "the salt comes from somewhere else");
		assertTrue(NotedRandom.gave(firstBlock), "the first block comes from somewhere else");
		assertFalse(Arrays.areEqual(salt, firstBlock));
	}

	/** Stands in front of the others, so that {@code new SecureRandom()} takes its source */
	private static final class NotingProvider extends Provider
	{
		private NotingProvider()
		{
			super("Noting", "1", "notes what the secure random gives");
			putService(new Service(this, "SecureRandom", "Noted", NotedRandom.class.getName(),
				List.of(), Map.of())
			{
				@Override
				public Object newInstance(final Object constructorParameter)
				{
					return new NotedRandom();
				}
			});
		}
	}

	/** Gives what the JDK's own source gives, and notes it */
	private static final class NotedRandom extends SecureRandomSpi
	{
		private static final List<byte[]> DRAWN = new CopyOnWriteArrayList<>();

		private final SecureRandom source = sourceOfTheJdk();

		private static SecureRandom sourceOfTheJdk()
		{
			try
			{
				return SecureRandom.getInstance("DRBG");
			}
			catch (NoSuchAlgorithmException e)
			{
				throw new IllegalStateException("the JDK has no DRBG", e);
			}
		}

		private static boolean gave(final byte[] bytes)
		{
			return DRAWN.stream().anyMatch(drawn -> Arrays.areEqual(drawn, bytes));
		}

		@Override
		protected void engineSetSeed(final byte[] seed)
		{
			source.setSeed(seed);
		}

		@Override
		protected void engineNextBytes(final byte[] bytes)
		{
			source.nextBytes(bytes);
			DRAWN.add(bytes.clone());
		}

		@Override
		protected byte[] engineGenerateSeed(final int length)
		{
			return source.generateSeed(length);
		}
	}

	@ParameterizedTest(name = "{0}")
	@CsvSource({ "RSA, SHA256withRSA", "EC, SHA256withECDSA", "Ed25519, Ed25519",
			"ML-DSA-65, ML-DSA" })
	@DisplayName("what is read back signs as the key did, and another password opens nothing")
	void whatWasWritten_opensWithItsPasswordOnly(final String algorithm,
		final String signatureAlgorithm) throws Exception
	{
		KeyPair keyPair = KeyPairGenerator.getInstance(algorithm).generateKeyPair();
		char[] anotherPassword = ("throwaway-" + UUID.randomUUID()).toCharArray();

		byte[] written = EncryptedPrivateKeyWriter
			.encryptPrivateKeyWithPassword(keyPair.getPrivate(), password);

		Signature signature = Signature.getInstance(signatureAlgorithm);
		signature
			.initSign(EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(written, password));
		signature.update(written);
		byte[] signed = signature.sign();
		signature.initVerify(keyPair.getPublic());
		signature.update(written);
		assertTrue(signature.verify(signed));
		assertThrows(InvalidKeySpecException.class, () -> EncryptedPrivateKeyReader
			.readPasswordProtectedPrivateKey(written, anotherPassword));
	}

	@Test
	@DisplayName("a password with an accent and a sign of three bytes opens what it protects")
	void aPasswordBehindAscii_opensWhatItProtects() throws Exception
	{
		char[] behindAscii = (UUID.randomUUID() + "\u00e9\u20ac").toCharArray();

		byte[] written = EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(rsaKey,
			behindAscii);

		assertEquals(rsaKey,
			EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(written, behindAscii));
		assertEquals(rsaKey,
			EncryptedPrivateKeyWriter.getPasswordProtectedPrivateKey(written, behindAscii));
	}

	@Test
	@DisplayName("a file of 13.4 and before opens as it did")
	void whatTheVersionsBeforeWrote_opensAsBefore() throws Exception
	{
		byte[] written = asWrittenBefore(rsaKey, password);

		assertEquals(rsaKey,
			EncryptedPrivateKeyReader.readPasswordProtectedPrivateKey(written, password));
		assertEquals(rsaKey,
			EncryptedPrivateKeyWriter.getPasswordProtectedPrivateKey(written, password));
	}

	/** PKCS#12 triple DES with 20 rounds and a salt of 8 bytes, as the writer made it up to 13.4 */
	private static byte[] asWrittenBefore(final PrivateKey privateKey, final char[] password)
		throws Exception
	{
		byte[] salt = new byte[8];
		new SecureRandom().nextBytes(salt);
		Cipher cipher = Cipher.getInstance("PBEWithSHA1AndDESede");
		cipher.init(Cipher.ENCRYPT_MODE, SecretKeyFactory.getInstance("PBEWithSHA1AndDESede")
			.generateSecret(new PBEKeySpec(password)), new PBEParameterSpec(salt, 20));
		return new EncryptedPrivateKeyInfo(new AlgorithmIdentifier(
			PKCSObjectIdentifiers.pbeWithSHAAnd3_KeyTripleDES_CBC, new PKCS12PBEParams(salt, 20)),
			cipher.doFinal(privateKey.getEncoded())).getEncoded();
	}

	private static PBES2Parameters encryptionOf(final byte[] encryptedPrivateKey)
	{
		AlgorithmIdentifier encryption = EncryptedPrivateKeyInfo.getInstance(encryptedPrivateKey)
			.getEncryptionAlgorithm();
		assertEquals(PKCSObjectIdentifiers.id_PBES2, encryption.getAlgorithm());
		return PBES2Parameters.getInstance(encryption.getParameters());
	}

	private static PBKDF2Params derivationOf(final PBES2Parameters encryption)
	{
		return PBKDF2Params.getInstance(encryption.getKeyDerivationFunc().getParameters());
	}

	private static byte[] firstBlockOf(final PBES2Parameters encryption)
	{
		return ASN1OctetString.getInstance(encryption.getEncryptionScheme().getParameters())
			.getOctets();
	}
}
