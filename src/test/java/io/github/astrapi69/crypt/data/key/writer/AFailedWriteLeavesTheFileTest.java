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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.util.UUID;
import java.util.stream.Stream;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.key.KeyFileFormat;
import io.github.astrapi69.crypt.data.factory.KeyStoreFactory;
import io.github.astrapi69.crypt.data.key.KeyStoreExtensions;

/**
 * Whoever saves a key, a certificate or a key store over a file that is there still has the old one
 * when there is nothing to write
 */
class AFailedWriteLeavesTheFileTest
{

	private static final byte[] BEFORE = "what the file held before"
		.getBytes(StandardCharsets.US_ASCII);

	@TempDir
	Path directory;

	/** A call that writes into a file */
	@FunctionalInterface
	interface WriteAction
	{
		void write(File file) throws Exception;
	}

	/**
	 * One call that has nothing to write
	 *
	 * @param description
	 *            the call and why it fails
	 * @param action
	 *            the call
	 */
	record FailingWrite(String description, WriteAction action) {
		@Override
		public String toString()
		{
			return description;
		}
	}

	@BeforeAll
	static void addTheProvider()
	{
		Security.addProvider(new BouncyCastleProvider());
	}

	/** A key that stays in its token has no encoding, as {@link PrivateKey#getEncoded()} says */
	private static PrivateKey aPrivateKeyInAToken()
	{
		return new PrivateKey()
		{
			@Override
			public String getAlgorithm()
			{
				return "RSA";
			}

			@Override
			public String getFormat()
			{
				return null;
			}

			@Override
			public byte[] getEncoded()
			{
				return null;
			}
		};
	}

	static Stream<FailingWrite> failingWrites()
	{
		char[] password = UUID.randomUUID().toString().toCharArray();
		return Stream.of(
			new FailingWrite("PrivateKeyWriter.write, a key without an encoding",
				file -> PrivateKeyWriter.write(aPrivateKeyInAToken(), file)),
			new FailingWrite("EncryptedPrivateKeyWriter, a key without an encoding",
				file -> EncryptedPrivateKeyWriter
					.encryptPrivateKeyWithPassword(aPrivateKeyInAToken(), file, password)),
			new FailingWrite("PublicKeyWriter.write, no key",
				file -> PublicKeyWriter.write((PublicKey)null, file)),
			new FailingWrite("CertificateWriter.write, no certificate",
				file -> CertificateWriter.write(null, file, KeyFileFormat.PEM)),
			new FailingWrite("CertificateWriter.writeInDerFormat, no certificate",
				file -> CertificateWriter.writeInDerFormat(null, file)),
			new FailingWrite("CertificateWriter.writeInPemFormat, no certificate",
				file -> CertificateWriter.writeInPemFormat(null, file)),
			new FailingWrite("KeyStoreExtensions.store, a key store nobody loaded",
				file -> KeyStoreExtensions.store(KeyStore.getInstance("PKCS12"), file, password)),
			new FailingWrite("KeyStoreFactory.newKeyStore, no password for a JKS file",
				file -> KeyStoreFactory.newKeyStore(file, "JKS", (char[])null)));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("failingWrites")
	void aFileThatWasThere_keepsWhatItHeld(final FailingWrite failingWrite) throws Exception
	{
		Path file = Files.write(directory.resolve("saved"), BEFORE);

		assertThrows(Exception.class, () -> failingWrite.action().write(file.toFile()));

		assertArrayEquals(BEFORE, Files.readAllBytes(file));
	}

	/** Nothing of a longer file is left behind the new one */
	@Test
	void aWriteThatSucceeds_replacesTheWholeFile() throws Exception
	{
		PublicKey publicKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPublic();
		Path file = Files.write(directory.resolve("saved"),
			new byte[publicKey.getEncoded().length + 100]);

		PublicKeyWriter.write(publicKey, file.toFile());

		assertArrayEquals(publicKey.getEncoded(), Files.readAllBytes(file));
	}

}
