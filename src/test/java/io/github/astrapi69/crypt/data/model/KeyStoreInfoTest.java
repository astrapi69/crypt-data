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
package io.github.astrapi69.crypt.data.model;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.io.File;
import java.util.Arrays;
import java.util.UUID;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.github.astrapi69.crypt.api.type.KeystoreType;
import io.github.astrapi69.file.create.model.FileInfo;

/**
 * The test of what the text of a {@link KeyStoreInfo} and of its builder says: where the key store
 * is and of which type, but not its password, since such a text ends up in log files and error
 * messages
 */
class KeyStoreInfoTest
{

	private static final FileInfo STORE_FILE = FileInfo.toFileInfo(new File("a-store.p12"));

	/** Made up for each run, so no literal in this file reads as a credential */
	private final char[] throwaway = UUID.randomUUID().toString().toCharArray();

	private KeyStoreInfo.KeyStoreInfoBuilder<?, ?> builder()
	{
		return KeyStoreInfo.builder().fileInfo(STORE_FILE).type(KeystoreType.PKCS12.name())
			.keystorePassword(throwaway);
	}

	@Test
	@DisplayName("the text of a key store names the file and the type, and nothing else")
	void theTextNamesTheFileAndTheType()
	{
		assertEquals("KeyStoreInfo(fileInfo=" + STORE_FILE + ", type=PKCS12)",
			builder().build().toString());
	}

	@Test
	@DisplayName("the text of the builder names the file and the type, and nothing else")
	void theTextOfTheBuilderNamesTheFileAndTheType()
	{
		assertEquals("KeyStoreInfo.KeyStoreInfoBuilder(fileInfo=" + STORE_FILE + ", type=PKCS12)",
			builder().toString());
	}

	@Test
	@DisplayName("neither text holds the password, as a word or as a list of its characters")
	void neitherTextHoldsThePassword()
	{
		String bothTexts = builder().toString() + builder().build();

		assertFalse(bothTexts.contains(String.valueOf(throwaway)), "the password as a word");
		assertFalse(bothTexts.contains(Arrays.toString(throwaway)), "the password as characters");
	}

	@Test
	@DisplayName("the password itself stays readable for the code that opens the key store")
	void theGetterStillReturnsThePassword()
	{
		assertArrayEquals(throwaway, builder().build().getKeystorePassword());
	}

}
