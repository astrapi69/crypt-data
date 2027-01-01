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

import java.util.Objects;

import io.github.astrapi69.crypt.api.key.PemType;

/**
 * Data class representing a PEM-encoded key model.
 */
public class PemKeyModel
{
	/**
	 * The type of the PEM key.
	 */
	private final PemType keyType;

	/**
	 * The PEM-encoded key.
	 */
	private final String pemEncoded;

	/**
	 * The algorithm used for the key.
	 */
	private final String algorithm;

	/**
	 * The builder of {@link PemKeyModel}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link PemKeyModel} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class PemKeyModelBuilder<C extends PemKeyModel, B extends PemKeyModel.PemKeyModelBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link PemKeyModel#builder()} returns one, and a subclass of
		 * {@link PemKeyModel} builds its own through it
		 */
		public PemKeyModelBuilder()
		{
		}

		private PemType keyType;

		private String pemEncoded;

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
			PemKeyModel.PemKeyModelBuilder.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final PemKeyModel instance,
			final PemKeyModel.PemKeyModelBuilder<?, ?> b)
		{
			b.keyType(instance.keyType);
			b.pemEncoded(instance.pemEncoded);
			b.algorithm(instance.algorithm);
		}

		/**
		 * Sets the type of the PEM key of the {@link PemKeyModel} this builder builds
		 *
		 * @param keyType
		 *            the type of the PEM key
		 * @return this builder
		 */
		public B keyType(final PemType keyType)
		{
			Objects.requireNonNull(keyType, "keyType is marked non-null but is null");
			this.keyType = keyType;
			return self();
		}

		/**
		 * Sets the PEM-encoded key of the {@link PemKeyModel} this builder builds
		 *
		 * @param pemEncoded
		 *            the PEM-encoded key
		 * @return this builder
		 */
		public B pemEncoded(final String pemEncoded)
		{
			Objects.requireNonNull(pemEncoded, "pemEncoded is marked non-null but is null");
			this.pemEncoded = pemEncoded;
			return self();
		}

		/**
		 * Sets the algorithm used for the key of the {@link PemKeyModel} this builder builds
		 *
		 * @param algorithm
		 *            the algorithm used for the key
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
		 * Builds a new {@link PemKeyModel} from the values of this builder
		 *
		 * @return the new {@link PemKeyModel}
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
			return "PemKeyModel.PemKeyModelBuilder(keyType=" + this.keyType + ", algorithm="
				+ this.algorithm + ")";
		}
	}

	private static final class PemKeyModelBuilderImpl
		extends
			PemKeyModel.PemKeyModelBuilder<PemKeyModel, PemKeyModel.PemKeyModelBuilderImpl>
	{
		private PemKeyModelBuilderImpl()
		{
		}

		@Override
		protected PemKeyModel.PemKeyModelBuilderImpl self()
		{
			return this;
		}

		@Override
		public PemKeyModel build()
		{
			return new PemKeyModel(this);
		}
	}

	/**
	 * Creates a new {@link PemKeyModel} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected PemKeyModel(final PemKeyModel.PemKeyModelBuilder<?, ?> b)
	{
		this.keyType = b.keyType;
		Objects.requireNonNull(keyType, "keyType is marked non-null but is null");
		this.pemEncoded = b.pemEncoded;
		Objects.requireNonNull(pemEncoded, "pemEncoded is marked non-null but is null");
		this.algorithm = b.algorithm;
		Objects.requireNonNull(algorithm, "algorithm is marked non-null but is null");
	}

	/**
	 * Creates a new, empty builder of {@link PemKeyModel}
	 *
	 * @return the new builder
	 */
	public static PemKeyModel.PemKeyModelBuilder<?, ?> builder()
	{
		return new PemKeyModel.PemKeyModelBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link PemKeyModel}
	 *
	 * @return the new builder
	 */
	public PemKeyModel.PemKeyModelBuilder<?, ?> toBuilder()
	{
		return new PemKeyModel.PemKeyModelBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the type of the PEM key
	 *
	 * @return the type of the PEM key
	 */
	public PemType getKeyType()
	{
		return this.keyType;
	}

	/**
	 * Returns the PEM-encoded key
	 *
	 * @return the PEM-encoded key
	 */
	public String getPemEncoded()
	{
		return this.pemEncoded;
	}

	/**
	 * Returns the algorithm used for the key
	 *
	 * @return the algorithm used for the key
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
		if (!(o instanceof PemKeyModel other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getKeyType(), other.getKeyType())
			&& Objects.equals(getPemEncoded(), other.getPemEncoded())
			&& Objects.equals(getAlgorithm(), other.getAlgorithm());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getKeyType(), getPemEncoded(), getAlgorithm());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link PemKeyModel}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link PemKeyModel}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof PemKeyModel;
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
		return "PemKeyModel(keyType=" + this.getKeyType() + ", algorithm=" + this.getAlgorithm()
			+ ")";
	}
}
