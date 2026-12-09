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
package io.github.astrapi69.crypt.data.algorithm;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.meanbean.lang.Factory;
import org.meanbean.test.BeanTester;
import org.meanbean.test.BeanVerifier;

import io.github.astrapi69.crypt.api.algorithm.Algorithm;

/**
 * Test class for the class {@link CryptoAlgorithm}
 */
public class CryptoAlgorithmTest
{

	/**
	 * Test method for {@link CryptoAlgorithm#newAlgorithm(String)}
	 */
	@Test
	public void testNewAlgorithm()
	{
		String name;
		Algorithm interfaceAes;
		String algorithmName;
		String algorithm;
		CryptoAlgorithm aes;
		algorithmName = "AES";
		aes = (CryptoAlgorithm)CryptoAlgorithm.newAlgorithm(algorithmName);
		assertNotNull(aes);
		algorithm = aes.getAlgorithm();
		name = aes.name();
		assertEquals(algorithmName, name);
		assertEquals(algorithm, name);
		interfaceAes = CryptoAlgorithm.newAlgorithm(algorithmName);
		name = interfaceAes.getAlgorithm();
		assertEquals(algorithmName, name);
	}

	/**
	 * Two algorithms are equal when they name the same algorithm, and never equal to an object of
	 * another type, even one that carries the same name
	 */
	@Test
	public void equalsComparesTheAlgorithmName()
	{
		CryptoAlgorithm aes = (CryptoAlgorithm)CryptoAlgorithm.newAlgorithm("AES");

		assertEquals(aes, CryptoAlgorithm.newAlgorithm("AES"));
		assertEquals(aes.hashCode(), CryptoAlgorithm.newAlgorithm("AES").hashCode());
		assertNotEquals(aes, CryptoAlgorithm.newAlgorithm("RSA"));
		assertNotEquals(aes, "AES");
		assertNotEquals(aes, null);
		assertNotEquals(aes.hashCode(), CryptoAlgorithm.newAlgorithm("RSA").hashCode());
	}

	/**
	 * {@link CryptoAlgorithm#toString()} names the class and the algorithm, in the format the
	 * releases before had
	 */
	@Test
	public void toStringNamesTheAlgorithm()
	{
		assertEquals("CryptoAlgorithm(algorithm=AES)",
			CryptoAlgorithm.newAlgorithm("AES").toString());
	}

	/**
	 * {@link CryptoAlgorithm#canEqual(Object)} accepts a {@link CryptoAlgorithm} and nothing else
	 */
	@Test
	public void canEqualAcceptsACryptoAlgorithmOnly()
	{
		CryptoAlgorithm aes = (CryptoAlgorithm)CryptoAlgorithm.newAlgorithm("AES");

		assertTrue(aes.canEqual(CryptoAlgorithm.newAlgorithm("RSA")));
		assertFalse(aes.canEqual("AES"));
		assertFalse(aes.canEqual(null));
	}

	/**
	 * Test method for {@link CryptoAlgorithm} with {@link BeanTester}
	 */
	@Test
	public void testWithBeanTester()
	{
		BeanVerifier.forClass(CryptoAlgorithm.class).editSettings()
			.registerFactory(CryptoAlgorithm.class, new Factory<CryptoAlgorithm>()
			{
				@Override
				public CryptoAlgorithm create()
				{
					return (CryptoAlgorithm)CryptoAlgorithm.newAlgorithm("AES");
				}
			}).edited().verifyGettersAndSetters();

		BeanVerifier.forClass(CryptoAlgorithm.class).editSettings()
			.registerFactory(CryptoAlgorithm.class, () -> {
				return (CryptoAlgorithm)CryptoAlgorithm.newAlgorithm("AES");
			}).edited().verifyGettersAndSetters();

		BeanVerifier.forClass(CryptoAlgorithm.class).editSettings()
			.registerFactory(CryptoAlgorithm.class,
				() -> (CryptoAlgorithm)CryptoAlgorithm.newAlgorithm("AES"))
			.edited().verifyGettersAndSetters().verifyEqualsAndHashCode().verifyToString();
	}

}
