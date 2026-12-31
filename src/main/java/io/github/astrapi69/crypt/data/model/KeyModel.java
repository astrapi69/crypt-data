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

import io.github.astrapi69.crypt.api.key.KeyType;

/**
 * Data class representing key information.
 */
public class KeyModel
{
	/**
	 * The type of the key.
	 */
	private final KeyType keyType;

	/**
	 * The encoded key.
	 */
	private final byte[] encoded;

	/**
	 * The algorithm of the key.
	 */
	private final String algorithm;

	/**
	 * The builder of {@link KeyModel}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link KeyModel} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class KeyModelBuilder<C extends KeyModel, B extends KeyModel.KeyModelBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link KeyModel#builder()} returns one, and a subclass of
		 * {@link KeyModel} builds its own through it
		 */
		public KeyModelBuilder()
		{
		}

		private KeyType keyType;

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
			KeyModel.KeyModelBuilder.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final KeyModel instance,
			final KeyModel.KeyModelBuilder<?, ?> b)
		{
			b.keyType(instance.keyType);
			b.encoded(instance.encoded);
			b.algorithm(instance.algorithm);
		}

		/**
		 * Sets the type of the key of the {@link KeyModel} this builder builds
		 *
		 * @param keyType
		 *            the type of the key
		 * @return this builder
		 */
		public B keyType(final KeyType keyType)
		{
			Objects.requireNonNull(keyType, "keyType is marked non-null but is null");
			this.keyType = keyType;
			return self();
		}

		/**
		 * Sets the encoded key of the {@link KeyModel} this builder builds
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
		 * Sets the algorithm of the key of the {@link KeyModel} this builder builds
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
		 * Builds a new {@link KeyModel} from the values of this builder
		 *
		 * @return the new {@link KeyModel}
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
			return "KeyModel.KeyModelBuilder(keyType=" + this.keyType + ", algorithm="
				+ this.algorithm + ")";
		}
	}

	private static final class KeyModelBuilderImpl
		extends
			KeyModel.KeyModelBuilder<KeyModel, KeyModel.KeyModelBuilderImpl>
	{
		private KeyModelBuilderImpl()
		{
		}

		@Override
		protected KeyModel.KeyModelBuilderImpl self()
		{
			return this;
		}

		@Override
		public KeyModel build()
		{
			return new KeyModel(this);
		}
	}

	/**
	 * Creates a new {@link KeyModel} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected KeyModel(final KeyModel.KeyModelBuilder<?, ?> b)
	{
		this.keyType = b.keyType;
		Objects.requireNonNull(keyType, "keyType is marked non-null but is null");
		this.encoded = b.encoded;
		Objects.requireNonNull(encoded, "encoded is marked non-null but is null");
		this.algorithm = b.algorithm;
		Objects.requireNonNull(algorithm, "algorithm is marked non-null but is null");
	}

	/**
	 * Creates a new, empty builder of {@link KeyModel}
	 *
	 * @return the new builder
	 */
	public static KeyModel.KeyModelBuilder<?, ?> builder()
	{
		return new KeyModel.KeyModelBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link KeyModel}
	 *
	 * @return the new builder
	 */
	public KeyModel.KeyModelBuilder<?, ?> toBuilder()
	{
		return new KeyModel.KeyModelBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the type of the key
	 *
	 * @return the type of the key
	 */
	public KeyType getKeyType()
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
		if (!(o instanceof KeyModel other) || !other.canEqual(this))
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
	 * {@link KeyModel}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link KeyModel}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof KeyModel;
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
		return "KeyModel(keyType=" + this.getKeyType() + ", algorithm=" + this.getAlgorithm() + ")";
	}
}
