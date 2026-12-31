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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.InvalidAlgorithmParameterException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.Security;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.UUID;

import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PBEParameter;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.github.astrapi69.crypt.data.key.reader.EncryptedPrivateKeyReader;

/**
 * {@link EncryptedPrivateKeyWriter#getPasswordProtectedPrivateKey(byte[], char[])} is the
 * counterpart of
 * {@link EncryptedPrivateKeyWriter#encryptPrivateKeyWithPassword(PrivateKey, char[])} and opens
 * whatever that wrote
 */
class TheCounterpartOpensWhatWasWrittenTest
{

	private final char[] opens = UUID.randomUUID().toString().toCharArray();

	/** Without Bouncy Castle nothing here can be read or written but with the JDK's providers */
	@BeforeEach
	void registerBouncyCastle()
	{
		if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
		{
			Security.addProvider(new BouncyCastleProvider());
		}
	}

	/** Every key that is written can be opened again, whatever it was made with */
	@ParameterizedTest
	@ValueSource(strings = { "RSA", "DSA", "EC", "Ed25519", "Ed448", "X25519", "DH", "ML-DSA-65",
			"ML-KEM-768" })
	void aKeyOfEveryAlgorithm_isOpened(final String algorithm) throws Exception
	{
		PrivateKey written = KeyPairGenerator.getInstance(algorithm).generateKeyPair().getPrivate();

		PrivateKey opened = EncryptedPrivateKeyWriter.getPasswordProtectedPrivateKey(
			EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(written, opens), opens);

		assertEquals(KeyFactory.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME)
			.generatePrivate(new PKCS8EncodedKeySpec(written.getEncoded())), opened);
	}

	/** Whoever has registered no Bouncy Castle reads the keys the JDK knows, as before */
	@ParameterizedTest
	@ValueSource(strings = { "RSA", "EC" })
	void withoutBouncyCastle_theProvidersThatAreThereOpenIt(final String algorithm) throws Exception
	{
		Provider bouncyCastle = Security.getProvider(BouncyCastleProvider.PROVIDER_NAME);
		Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME);
		try
		{
			PrivateKey written = KeyPairGenerator.getInstance(algorithm).generateKeyPair()
				.getPrivate();

			PrivateKey opened = EncryptedPrivateKeyWriter.getPasswordProtectedPrivateKey(
				EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(written, opens), opens);

			assertEquals(written, opened);
		}
		finally
		{
			Security.addProvider(bouncyCastle);
		}
	}

	/** A wrong password is told as one, for a key of any algorithm */
	@Test
	void aWrongPassword_isRefused() throws Exception
	{
		byte[] written = EncryptedPrivateKeyWriter.encryptPrivateKeyWithPassword(
			KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPrivate(), opens);
		char[] another = UUID.randomUUID().toString().toCharArray();

		assertThrows(InvalidKeySpecException.class,
			() -> EncryptedPrivateKeyWriter.getPasswordProtectedPrivateKey(written, another));
	}

	/** The bound of the reader holds here too */
	@Test
	void anIterationCountOutOfBounds_isRefused() throws Exception
	{
		byte[] asksForTooMany = new EncryptedPrivateKeyInfo(
			new AlgorithmIdentifier(PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC,
				new PBEParameter(new byte[8],
					EncryptedPrivateKeyReader.MAXIMUM_ITERATION_COUNT + 1)),
			new byte[8]).getEncoded();

		assertTrue(assertThrows(InvalidAlgorithmParameterException.class,
			() -> EncryptedPrivateKeyWriter.getPasswordProtectedPrivateKey(asksForTooMany, opens))
				.getMessage().contains("10000001"));
	}

}
