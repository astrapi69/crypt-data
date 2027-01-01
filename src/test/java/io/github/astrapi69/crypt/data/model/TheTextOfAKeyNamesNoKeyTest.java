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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import io.github.astrapi69.crypt.api.algorithm.SunJCEAlgorithm;
import io.github.astrapi69.crypt.api.key.KeyType;
import io.github.astrapi69.crypt.api.key.PemType;

/**
 * The test of what the text of a model that carries a key says: of which type the key is, but not
 * the key, since such a text ends up in log files and error messages
 */
class TheTextOfAKeyNamesNoKeyTest
{

	private static final String PRIVATE_KEY = KeyType.PRIVATE_KEY.getDisplayValue();

	/** Made for this run, never written to a file */
	private static byte[] encoded;
	private static String algorithm;
	private static String pemEncoded;

	/** What a caller of {@link CryptModel} hands over as the key is often a password */
	private static final String THROWAWAY = UUID.randomUUID().toString();
	private static final byte[] SALT = { 7, 21, 63, 11, 5, 93, 28, 42 };

	@BeforeAll
	static void aPrivateKey() throws Exception
	{
		PrivateKey privateKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
			.getPrivate();
		encoded = privateKey.getEncoded();
		algorithm = privateKey.getAlgorithm();
		pemEncoded = Base64.getMimeEncoder().encodeToString(encoded);
	}

	private static KeyInfo keyInfo()
	{
		return KeyInfo.builder().keyType(PRIVATE_KEY).encoded(encoded).algorithm(algorithm).build();
	}

	private static CryptModel.CryptModelBuilder<Object, String, String, ?, ?> cryptModel()
	{
		return CryptModel.<Object, String, String> builder()
			.algorithm(SunJCEAlgorithm.PBEWithMD5AndDES).key(THROWAWAY).salt(SALT)
			.iterationCount(19).operationMode(1);
	}

	static Stream<Arguments> texts() throws Exception
	{
		String named = "(keyType=" + PRIVATE_KEY + ", algorithm=" + algorithm + ")";
		KeyModel.KeyModelBuilder<?, ?> keyModel = KeyModel.builder().keyType(KeyType.PRIVATE_KEY)
			.encoded(encoded).algorithm(algorithm);
		PemKeyInfo.PemKeyInfoBuilder<?, ?> pemKeyInfo = PemKeyInfo.builder().keyType(PRIVATE_KEY)
			.pemEncoded(pemEncoded).algorithm(algorithm);
		PemKeyModel.PemKeyModelBuilder<?, ?> pemKeyModel = PemKeyModel.builder()
			.keyType(PemType.PRIVATE_KEY).pemEncoded(pemEncoded).algorithm(algorithm);
		String cryptModelSays = "(algorithm=" + SunJCEAlgorithm.PBEWithMD5AndDES
			+ ", cipher=null, decorators=[], initialized=false, iterationCount=19, operationMode=1)";
		return Stream.of(Arguments.of(keyInfo(), "KeyInfo" + named),
			Arguments.of(keyInfo().toBuilder(), "KeyInfo.KeyInfoBuilder" + named),
			Arguments.of(keyModel.build(),
				"KeyModel(keyType=" + KeyType.PRIVATE_KEY + ", algorithm=" + algorithm + ")"),
			Arguments.of(keyModel,
				"KeyModel.KeyModelBuilder(keyType=" + KeyType.PRIVATE_KEY + ", algorithm="
					+ algorithm + ")"),
			Arguments.of(pemKeyInfo.build(), "PemKeyInfo" + named),
			Arguments.of(pemKeyInfo, "PemKeyInfo.PemKeyInfoBuilder" + named),
			Arguments.of(pemKeyModel.build(),
				"PemKeyModel(keyType=" + PemType.PRIVATE_KEY + ", algorithm=" + algorithm + ")"),
			Arguments.of(pemKeyModel,
				"PemKeyModel.PemKeyModelBuilder(keyType=" + PemType.PRIVATE_KEY + ", algorithm="
					+ algorithm + ")"),
			Arguments.of(cryptModel().build(), "CryptModel" + cryptModelSays),
			Arguments.of(cryptModel(), "CryptModel.CryptModelBuilder"
				+ cryptModelSays.replace("decorators=[]", "decorators=null")));
	}

	@ParameterizedTest(name = "{1}")
	@MethodSource("texts")
	@DisplayName("the text names what kind of key it is, and nothing of the key")
	void theTextNamesTheKindOfTheKey(final Object modelOrBuilder, final String expected)
	{
		assertEquals(expected, modelOrBuilder.toString());
	}

	static Stream<Arguments> modelsThatHoldAKeyInfo()
	{
		return Stream.of(
			Arguments.of("CertificateInfo", CertificateInfo.builder().privateKeyInfo(keyInfo())),
			Arguments.of("CertificateV1Info",
				CertificateV1Info.builder().privateKeyInfo(keyInfo())),
			Arguments.of("SharedSecretInfo",
				SharedSecretInfo.builder().privateKeyInfo(keyInfo()).build()));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("modelsThatHoldAKeyInfo")
	@DisplayName("a model that holds a private key as a KeyInfo does not print it either")
	void aModelThatHoldsAKeyDoesNotPrintIt(final String name, final Object model)
	{
		String text = model.toString();

		assertTrue(text.contains("KeyInfo(keyType=" + PRIVATE_KEY), text);
		assertFalse(text.contains(Arrays.toString(encoded)), "the key as a list of bytes");
		assertFalse(text.contains(HexFormat.of().formatHex(encoded)), "the key in hex");
		assertFalse(text.contains(Base64.getEncoder().encodeToString(encoded)),
			"the key in base64");
	}

	@Test
	@DisplayName("the key itself stays readable for the code that works with it")
	void theGettersStillReturnTheKey()
	{
		assertArrayEquals(encoded, keyInfo().getEncoded());
		assertEquals(THROWAWAY, cryptModel().build().getKey());
		assertArrayEquals(SALT, cryptModel().build().getSalt());
	}

}
