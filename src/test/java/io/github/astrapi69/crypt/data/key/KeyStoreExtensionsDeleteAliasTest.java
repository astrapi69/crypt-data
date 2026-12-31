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
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.Certificate;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import io.github.astrapi69.crypt.api.algorithm.key.KeyPairGeneratorAlgorithm;
import io.github.astrapi69.crypt.api.type.KeystoreType;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.crypt.data.factory.KeyStoreFactory;

/**
 * {@link KeyStoreExtensions#deleteAlias(File, String, String)} is given a file and no type, so it
 * has to find out itself what kind of key store the file holds
 */
// the methods that take a password as text are tested for as long as they are there
@SuppressWarnings("deprecation")
class KeyStoreExtensionsDeleteAliasTest
{

	private static final String PASSWORD = "throwaway-" + UUID.randomUUID();

	@TempDir
	File temporaryDirectory;

	private File keystoreFile;

	@BeforeAll
	static void registerBouncyCastle()
	{
		Security.addProvider(new BouncyCastleProvider());
	}

	@BeforeEach
	void nameTheFile()
	{
		keystoreFile = new File(temporaryDirectory, "keystore");
	}

	@ParameterizedTest
	@EnumSource(value = KeystoreType.class, names = { "JKS", "JCEKS", "PKCS12" })
	@DisplayName("the alias is gone, the other entry stays and the file keeps its type")
	void deletesTheAliasFromEveryTypeOfStore(final KeystoreType type) throws Exception
	{
		storeWithTwoCertificates(type);

		KeyStoreExtensions.deleteAlias(keystoreFile, "second", PASSWORD);

		KeyStore keyStore = KeyStore.getInstance(keystoreFile, PASSWORD.toCharArray());
		assertEquals(type.name(), keyStore.getType());
		assertEquals(List.of("first"), Collections.list(keyStore.aliases()));
	}

	@ParameterizedTest
	@EnumSource(value = KeystoreType.class, names = { "JKS", "JCEKS", "PKCS12" })
	@DisplayName("a wrong password is an IOException and the file stays as it is")
	void aWrongPassword_leavesTheFileAsItIs(final KeystoreType type) throws Exception
	{
		storeWithTwoCertificates(type);
		byte[] before = Files.readAllBytes(keystoreFile.toPath());

		assertThrows(IOException.class,
			() -> KeyStoreExtensions.deleteAlias(keystoreFile, "second", PASSWORD + "?"));

		assertArrayEquals(before, Files.readAllBytes(keystoreFile.toPath()));
	}

	@Test
	@DisplayName("a file that is not there is a FileNotFoundException, and none is created")
	void aMissingFile_isNotFound()
	{
		assertThrows(FileNotFoundException.class,
			() -> KeyStoreExtensions.deleteAlias(keystoreFile, "second", PASSWORD));

		assertEquals(0, temporaryDirectory.list().length);
	}

	private void storeWithTwoCertificates(final KeystoreType type) throws Exception
	{
		Certificate certificate = TestObjectFactory.newCertificateForTests(
			KeyPairFactory.newKeyPair(KeyPairGeneratorAlgorithm.RSA, 2048).getPrivate());
		KeyStore keyStore = KeyStoreFactory.newKeyStore(keystoreFile, type.getType(), PASSWORD);
		KeyStoreExtensions.addCertificate(keyStore, "first", certificate);
		KeyStoreExtensions.addAndStoreCertificate(keyStore, keystoreFile, PASSWORD, "second",
			certificate);
	}
}
