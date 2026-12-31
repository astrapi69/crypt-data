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
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.KeyStore;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import io.github.astrapi69.crypt.api.type.KeystoreType;
import io.github.astrapi69.crypt.data.OpenDescriptors;

/**
 * {@link KeyStoreFactory} closes the file of a key store when it has read or written it. A file
 * left open cannot be replaced or deleted on Windows, and a process may open only so many
 */
class KeyStoreFactoryClosesItsFilesTest
{

	private static final String TYPE = KeystoreType.PKCS12.getType();

	private final char[] password = ("throwaway-" + UUID.randomUUID()).toCharArray();

	@TempDir
	File temporaryDirectory;

	private File keystoreFile;

	@BeforeEach
	void nameTheFile()
	{
		assumeTrue(OpenDescriptors.canBeCounted(),
			"this check reads /proc/self/fd, which only exists on Linux");
		keystoreFile = new File(temporaryDirectory, "keystore");
	}

	@Test
	@DisplayName("the file of a new key store is closed when it is written")
	void theFileOfANewKeyStoreIsClosed() throws Exception
	{
		KeyStoreFactory.newKeyStore(keystoreFile, TYPE, password);

		assertClosed();
	}

	@Test
	@DisplayName("the file of a key store is closed when it is read")
	void theFileOfALoadedKeyStoreIsClosed() throws Exception
	{
		storeAnEmptyKeyStore();

		KeyStoreFactory.loadKeyStore(keystoreFile, TYPE, password);

		assertClosed();
	}

	@Test
	@DisplayName("the file is closed when the password does not open it")
	void theFileIsClosedAfterAWrongPassword() throws Exception
	{
		storeAnEmptyKeyStore();
		char[] anotherPassword = ("throwaway-" + UUID.randomUUID()).toCharArray();

		assertThrows(IOException.class,
			() -> KeyStoreFactory.loadKeyStore(keystoreFile, TYPE, anotherPassword));

		assertClosed();
	}

	/** Written past the factory, so that only what the case under test opens can be left open */
	private void storeAnEmptyKeyStore() throws Exception
	{
		KeyStore keyStore = KeyStore.getInstance(TYPE);
		keyStore.load(null, password);
		try (OutputStream out = new FileOutputStream(keystoreFile))
		{
			keyStore.store(out, password);
		}
	}

	private void assertClosed() throws IOException
	{
		assertEquals(0, OpenDescriptors.openDescriptorsFor(keystoreFile.toPath().toRealPath()));
	}
}
