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

import java.io.Serializable;
import java.util.Arrays;
import java.util.Objects;

/**
 * The class {@link AesRsaCryptModel} holds a byte array of the encrypted asymmetric key and the
 * byte array of the encrypted object that is encrypted with the symmetric key
 */
public class AesRsaCryptModel implements Serializable
{
	/**
	 * The Constant serialVersionUID
	 */
	private static final long serialVersionUID = 1L;

	/**
	 * The encrypted symmetric key that was encrypted with the public key
	 */
	private final byte[] encryptedKey;

	/**
	 * The encrypted object with the symmetric key
	 */
	private final byte[] symmetricKeyEncryptedObject;

	/**
	 * The builder of {@link AesRsaCryptModel}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link AesRsaCryptModel} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class AesRsaCryptModelBuilder<C extends AesRsaCryptModel, B extends AesRsaCryptModel.AesRsaCryptModelBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link AesRsaCryptModel#builder()} returns one, and a subclass of
		 * {@link AesRsaCryptModel} builds its own through it
		 */
		public AesRsaCryptModelBuilder()
		{
		}

		private byte[] encryptedKey;

		private byte[] symmetricKeyEncryptedObject;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			AesRsaCryptModel.AesRsaCryptModelBuilder.$fillValuesFromInstanceIntoBuilder(instance,
				this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final AesRsaCryptModel instance,
			final AesRsaCryptModel.AesRsaCryptModelBuilder<?, ?> b)
		{
			b.encryptedKey(instance.encryptedKey);
			b.symmetricKeyEncryptedObject(instance.symmetricKeyEncryptedObject);
		}

		/**
		 * Sets the encrypted symmetric key that was encrypted with the public key of the
		 * {@link AesRsaCryptModel} this builder builds
		 *
		 * @param encryptedKey
		 *            the encrypted symmetric key that was encrypted with the public key
		 * @return this builder
		 */
		public B encryptedKey(final byte[] encryptedKey)
		{
			Objects.requireNonNull(encryptedKey, "encryptedKey is marked non-null but is null");
			this.encryptedKey = encryptedKey;
			return self();
		}

		/**
		 * Sets the encrypted object with the symmetric key of the {@link AesRsaCryptModel} this
		 * builder builds
		 *
		 * @param symmetricKeyEncryptedObject
		 *            the encrypted object with the symmetric key
		 * @return this builder
		 */
		public B symmetricKeyEncryptedObject(final byte[] symmetricKeyEncryptedObject)
		{
			Objects.requireNonNull(symmetricKeyEncryptedObject,
				"symmetricKeyEncryptedObject is marked non-null but is null");
			this.symmetricKeyEncryptedObject = symmetricKeyEncryptedObject;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link AesRsaCryptModel} from the values of this builder
		 *
		 * @return the new {@link AesRsaCryptModel}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "AesRsaCryptModel.AesRsaCryptModelBuilder(encryptedKey="
				+ Arrays.toString(this.encryptedKey) + ", symmetricKeyEncryptedObject="
				+ Arrays.toString(this.symmetricKeyEncryptedObject) + ")";
		}
	}

	private static final class AesRsaCryptModelBuilderImpl
		extends
			AesRsaCryptModel.AesRsaCryptModelBuilder<AesRsaCryptModel, AesRsaCryptModel.AesRsaCryptModelBuilderImpl>
	{
		private AesRsaCryptModelBuilderImpl()
		{
		}

		@Override
		protected AesRsaCryptModel.AesRsaCryptModelBuilderImpl self()
		{
			return this;
		}

		@Override
		public AesRsaCryptModel build()
		{
			return new AesRsaCryptModel(this);
		}
	}

	/**
	 * Creates a new {@link AesRsaCryptModel} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected AesRsaCryptModel(final AesRsaCryptModel.AesRsaCryptModelBuilder<?, ?> b)
	{
		this.encryptedKey = b.encryptedKey;
		Objects.requireNonNull(encryptedKey, "encryptedKey is marked non-null but is null");
		this.symmetricKeyEncryptedObject = b.symmetricKeyEncryptedObject;
		Objects.requireNonNull(symmetricKeyEncryptedObject,
			"symmetricKeyEncryptedObject is marked non-null but is null");
	}

	/**
	 * Creates a new, empty builder of {@link AesRsaCryptModel}
	 *
	 * @return the new builder
	 */
	public static AesRsaCryptModel.AesRsaCryptModelBuilder<?, ?> builder()
	{
		return new AesRsaCryptModel.AesRsaCryptModelBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link AesRsaCryptModel}
	 *
	 * @return the new builder
	 */
	public AesRsaCryptModel.AesRsaCryptModelBuilder<?, ?> toBuilder()
	{
		return new AesRsaCryptModel.AesRsaCryptModelBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the encrypted symmetric key that was encrypted with the public key
	 *
	 * @return the encrypted symmetric key that was encrypted with the public key
	 */
	public byte[] getEncryptedKey()
	{
		return this.encryptedKey;
	}

	/**
	 * Returns the encrypted object with the symmetric key
	 *
	 * @return the encrypted object with the symmetric key
	 */
	public byte[] getSymmetricKeyEncryptedObject()
	{
		return this.symmetricKeyEncryptedObject;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof AesRsaCryptModel other) || !other.canEqual(this))
		{
			return false;
		}
		return Arrays.equals(getEncryptedKey(), other.getEncryptedKey()) && Arrays
			.equals(getSymmetricKeyEncryptedObject(), other.getSymmetricKeyEncryptedObject());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(Arrays.hashCode(getEncryptedKey()),
			Arrays.hashCode(getSymmetricKeyEncryptedObject()));
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link AesRsaCryptModel}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link AesRsaCryptModel}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof AesRsaCryptModel;
	}

	@Override
	public String toString()
	{
		return "AesRsaCryptModel(encryptedKey=" + Arrays.toString(this.getEncryptedKey())
			+ ", symmetricKeyEncryptedObject="
			+ Arrays.toString(this.getSymmetricKeyEncryptedObject()) + ")";
	}

	/**
	 * Creates a new {@link AesRsaCryptModel} from the given values
	 *
	 * @param encryptedKey
	 *            the encrypted symmetric key that was encrypted with the public key
	 * @param symmetricKeyEncryptedObject
	 *            the encrypted object with the symmetric key
	 */
	public AesRsaCryptModel(final byte[] encryptedKey, final byte[] symmetricKeyEncryptedObject)
	{
		Objects.requireNonNull(encryptedKey, "encryptedKey is marked non-null but is null");
		Objects.requireNonNull(symmetricKeyEncryptedObject,
			"symmetricKeyEncryptedObject is marked non-null but is null");
		this.encryptedKey = encryptedKey;
		this.symmetricKeyEncryptedObject = symmetricKeyEncryptedObject;
	}
}
