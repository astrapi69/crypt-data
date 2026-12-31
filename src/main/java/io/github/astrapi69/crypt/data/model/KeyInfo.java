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

import java.util.Arrays;
import java.util.Objects;

/**
 * Data class representing key information
 */
public class KeyInfo
{
	/**
	 * The type of the key
	 */
	private final String keyType;

	/**
	 * The encoded key
	 */
	private final byte[] encoded;

	/**
	 * The algorithm of the key
	 */
	private final String algorithm;

	/**
	 * The builder of {@link KeyInfo}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link KeyInfo} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class KeyInfoBuilder<C extends KeyInfo, B extends KeyInfo.KeyInfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link KeyInfo#builder()} returns one, and a subclass of
		 * {@link KeyInfo} builds its own through it
		 */
		public KeyInfoBuilder()
		{
		}

		private String keyType;

		private byte[] encoded;

		private String algorithm;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			KeyInfo.KeyInfoBuilder.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final KeyInfo instance,
			final KeyInfo.KeyInfoBuilder<?, ?> b)
		{
			b.keyType(instance.keyType);
			b.encoded(instance.encoded);
			b.algorithm(instance.algorithm);
		}

		/**
		 * Sets the type of the key of the {@link KeyInfo} this builder builds
		 *
		 * @param keyType
		 *            the type of the key
		 * @return this builder
		 */
		public B keyType(final String keyType)
		{
			Objects.requireNonNull(keyType, "keyType is marked non-null but is null");
			this.keyType = keyType;
			return self();
		}

		/**
		 * Sets the encoded key of the {@link KeyInfo} this builder builds
		 *
		 * @param encoded
		 *            the encoded key
		 * @return this builder
		 */
		public B encoded(final byte[] encoded)
		{
			Objects.requireNonNull(encoded, "encoded is marked non-null but is null");
			this.encoded = encoded;
			return self();
		}

		/**
		 * Sets the algorithm of the key of the {@link KeyInfo} this builder builds
		 *
		 * @param algorithm
		 *            the algorithm of the key
		 * @return this builder
		 */
		public B algorithm(final String algorithm)
		{
			Objects.requireNonNull(algorithm, "algorithm is marked non-null but is null");
			this.algorithm = algorithm;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link KeyInfo} from the values of this builder
		 *
		 * @return the new {@link KeyInfo}
		 */
		public abstract C build();

		/**
		 * Returns the type and the algorithm of the key as text; the key is left out, since such a
		 * text ends up in log files and error messages
		 *
		 * @return the text without the key
		 */
		@Override
		public String toString()
		{
			return "KeyInfo.KeyInfoBuilder(keyType=" + this.keyType + ", algorithm="
				+ this.algorithm + ")";
		}
	}

	private static final class KeyInfoBuilderImpl
		extends
			KeyInfo.KeyInfoBuilder<KeyInfo, KeyInfo.KeyInfoBuilderImpl>
	{
		private KeyInfoBuilderImpl()
		{
		}

		@Override
		protected KeyInfo.KeyInfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public KeyInfo build()
		{
			return new KeyInfo(this);
		}
	}

	/**
	 * Creates a new {@link KeyInfo} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected KeyInfo(final KeyInfo.KeyInfoBuilder<?, ?> b)
	{
		this.keyType = b.keyType;
		Objects.requireNonNull(keyType, "keyType is marked non-null but is null");
		this.encoded = b.encoded;
		Objects.requireNonNull(encoded, "encoded is marked non-null but is null");
		this.algorithm = b.algorithm;
		Objects.requireNonNull(algorithm, "algorithm is marked non-null but is null");
	}

	/**
	 * Creates a new, empty builder of {@link KeyInfo}
	 *
	 * @return the new builder
	 */
	public static KeyInfo.KeyInfoBuilder<?, ?> builder()
	{
		return new KeyInfo.KeyInfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link KeyInfo}
	 *
	 * @return the new builder
	 */
	public KeyInfo.KeyInfoBuilder<?, ?> toBuilder()
	{
		return new KeyInfo.KeyInfoBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the type of the key
	 *
	 * @return the type of the key
	 */
	public String getKeyType()
	{
		return this.keyType;
	}

	/**
	 * Returns the encoded key
	 *
	 * @return the encoded key
	 */
	public byte[] getEncoded()
	{
		return this.encoded;
	}

	/**
	 * Returns the algorithm of the key
	 *
	 * @return the algorithm of the key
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
		if (!(o instanceof KeyInfo other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getKeyType(), other.getKeyType())
			&& Arrays.equals(getEncoded(), other.getEncoded())
			&& Objects.equals(getAlgorithm(), other.getAlgorithm());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getKeyType(), Arrays.hashCode(getEncoded()), getAlgorithm());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link KeyInfo}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link KeyInfo}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof KeyInfo;
	}

	/**
	 * Returns the type and the algorithm of the key as text; the key is left out, since such a text
	 * ends up in log files and error messages
	 *
	 * @return the text without the key
	 */
	@Override
	public String toString()
	{
		return "KeyInfo(keyType=" + this.getKeyType() + ", algorithm=" + this.getAlgorithm() + ")";
	}

	/**
	 * Creates a new {@link KeyInfo} from the given values
	 *
	 * @param keyType
	 *            the type of the key
	 * @param encoded
	 *            the encoded key
	 * @param algorithm
	 *            the algorithm of the key
	 */
	public KeyInfo(final String keyType, final byte[] encoded, final String algorithm)
	{
		Objects.requireNonNull(keyType, "keyType is marked non-null but is null");
		Objects.requireNonNull(encoded, "encoded is marked non-null but is null");
		Objects.requireNonNull(algorithm, "algorithm is marked non-null but is null");
		this.keyType = keyType;
		this.encoded = encoded;
		this.algorithm = algorithm;
	}
}
