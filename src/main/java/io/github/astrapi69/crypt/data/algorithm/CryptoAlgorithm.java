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

import java.util.Objects;

import io.github.astrapi69.crypt.api.algorithm.Algorithm;

/**
 * The class {@link CryptoAlgorithm} provides factory method for create an algorithm from string for
 * encryption or decryption.
 */
public class CryptoAlgorithm implements Algorithm
{
	/**
	 * the algorithm
	 */
	private final String algorithm;

	/**
	 * Private constructor
	 * <p>
	 * No null check on the parameter here on purpose: the only caller is the factory method
	 * {@link #newAlgorithm(String)}, whose {@code @NonNull} parameter already rejects null with the
	 * very same {@link NullPointerException} message
	 *
	 * @param algorithm
	 *            the algorithm
	 */
	private CryptoAlgorithm(final String algorithm)
	{
		this.algorithm = algorithm;
	}

	/**
	 * Factory method for creating a new {@link Algorithm} from the given string algorithm
	 *
	 * @param algorithm
	 *            the algorithm
	 * @return the new {@link Algorithm}
	 */
	public static Algorithm newAlgorithm(final String algorithm)
	{
		Objects.requireNonNull(algorithm, "algorithm is marked non-null but is null");
		return new CryptoAlgorithm(algorithm);
	}

	/**
	 * Gets the name of this algorithm
	 *
	 * @return the name of this algorithm
	 */
	public String name()
	{
		return this.algorithm;
	}

	/**
	 * Returns the algorithm
	 *
	 * @return the algorithm
	 */
	public String getAlgorithm()
	{
		return this.algorithm;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		// canEqual is not asked: the private constructor leaves no subclass that could refuse
		if (!(o instanceof CryptoAlgorithm other))
		{
			return false;
		}
		return Objects.equals(getAlgorithm(), other.getAlgorithm());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getAlgorithm());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link CryptoAlgorithm}. The constructor is private, so no subclass exists that could
	 * override it, and {@link #equals(Object)} does not ask it; it stays because it is part of the
	 * published API
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link CryptoAlgorithm}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof CryptoAlgorithm;
	}

	@Override
	public String toString()
	{
		return "CryptoAlgorithm(algorithm=" + this.getAlgorithm() + ")";
	}
}
