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

import java.lang.reflect.InvocationTargetException;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.util.Objects;
import java.util.Set;

import io.github.astrapi69.crypt.data.algorithm.AlgorithmExtensions;
import io.github.astrapi69.crypt.data.factory.KeyPairFactory;
import io.github.astrapi69.crypt.data.key.KeySizeExtensions;
import io.github.astrapi69.crypt.data.key.PrivateKeyExtensions;

/**
 * Data class representing key pair information
 */
public class KeyPairInfo
{
	/**
	 * The name of the EC named curve parameter specification
	 */
	private final String eCNamedCurveParameterSpecName;

	/**
	 * The algorithm used for the key pair
	 */
	private final String algorithm;

	/**
	 * The provider of the key pair
	 */
	private final String provider;

	/**
	 * The key size for the key pair
	 */
	private final int keySize;

	/**
	 * Factory method to create a new {@link KeyPair} object from the given {@link KeyPairInfo}
	 * object
	 *
	 * @param keyPairInfo
	 *            the {@link KeyPairInfo} object containing the key pair details
	 * @return the newly created {@link KeyPair} object
	 *
	 * @throws InvalidAlgorithmParameterException
	 *             if initialization of the cipher object fails
	 * @throws NoSuchAlgorithmException
	 *             if no Provider supports a KeyPairGeneratorSpi implementation for the specified
	 *             algorithm
	 * @throws NoSuchProviderException
	 *             if the specified provider is not registered in the security provider list
	 */
	public static KeyPair toKeyPair(KeyPairInfo keyPairInfo)
		throws InvalidAlgorithmParameterException, NoSuchAlgorithmException, NoSuchProviderException
	{
		Objects.requireNonNull(keyPairInfo, "keyPairInfo is marked non-null but is null");
		return KeyPairFactory.newKeyPair(keyPairInfo);
	}

	/**
	 * Factory method to create a new {@link KeyPairInfo} object from the given {@link KeyPair}
	 * object
	 *
	 * @param keyPair
	 *            the {@link KeyPair} object containing the key pair details
	 * @return the newly created {@link KeyPairInfo} object
	 */
	public static KeyPairInfo toKeyPairInfo(KeyPair keyPair)
	{
		Objects.requireNonNull(keyPair, "keyPair is marked non-null but is null");
		return KeyPairInfo.builder()
			.keySize(PrivateKeyExtensions.getKeyLength(keyPair.getPrivate()))
			.algorithm(keyPair.getPrivate().getAlgorithm()).build();
	}

	/**
	 * Validation method to see if the given {@link KeyPairInfo} object is valid for creation
	 *
	 * @param keyPairInfo
	 *            the {@link KeyPairInfo} object containing the key pair details
	 * @return true if the given {@link KeyPairInfo} object is valid for creation otherwise false
	 * @throws NoSuchMethodException
	 *             if the specified method cannot be found
	 * @throws InvocationTargetException
	 *             if the underlying method throws an exception
	 * @throws IllegalAccessException
	 *             if the method is inaccessible
	 */
	public static boolean isValid(KeyPairInfo keyPairInfo)
		throws InvocationTargetException, NoSuchMethodException, IllegalAccessException
	{
		Objects.requireNonNull(keyPairInfo, "keyPairInfo is marked non-null but is null");
		String keyGeneratorAlgorithm = keyPairInfo.getAlgorithm();
		boolean keyPairGenerator = AlgorithmExtensions.isValid("KeyPairGenerator",
			keyGeneratorAlgorithm);
		if (!keyPairGenerator)
		{
			// not a registered KeyPairGenerator algorithm name - nothing to probe key sizes for.
			// (Registered names are the upper-case forms reported by Security.getAlgorithms, e.g.
			// "RSA", "EC"; a mis-cased "rsa" is not recognised here.)
			return false;
		}
		Set<Integer> supportedKeySizes = KeySizeExtensions.getSupportedKeySizes(
			keyGeneratorAlgorithm, KeyPairGenerator.class, KeyPairGenerator::initialize,
			keyPairInfo.getKeySize() - 1, keyPairInfo.getKeySize() + 1, 1);
		return supportedKeySizes.contains(keyPairInfo.getKeySize());
	}

	/**
	 * The builder of {@link KeyPairInfo}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the type of the {@link KeyPairInfo} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class KeyPairInfoBuilder<C extends KeyPairInfo, B extends KeyPairInfo.KeyPairInfoBuilder<C, B>>
	{
		/**
		 * Creates a new builder; {@link KeyPairInfo#builder()} returns one, and a subclass of
		 * {@link KeyPairInfo} builds its own through it
		 */
		public KeyPairInfoBuilder()
		{
		}

		private String eCNamedCurveParameterSpecName;

		private String algorithm;

		private String provider;

		private int keySize;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C instance)
		{
			KeyPairInfo.KeyPairInfoBuilder.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static void $fillValuesFromInstanceIntoBuilder(final KeyPairInfo instance,
			final KeyPairInfo.KeyPairInfoBuilder<?, ?> b)
		{
			b.eCNamedCurveParameterSpecName(instance.eCNamedCurveParameterSpecName);
			b.algorithm(instance.algorithm);
			b.provider(instance.provider);
			b.keySize(instance.keySize);
		}

		/**
		 * Sets the name of the EC named curve parameter specification of the {@link KeyPairInfo}
		 * this builder builds
		 *
		 * @param eCNamedCurveParameterSpecName
		 *            the name of the EC named curve parameter specification
		 * @return this builder
		 */
		public B eCNamedCurveParameterSpecName(final String eCNamedCurveParameterSpecName)
		{
			this.eCNamedCurveParameterSpecName = eCNamedCurveParameterSpecName;
			return self();
		}

		/**
		 * Sets the algorithm used for the key pair of the {@link KeyPairInfo} this builder builds
		 *
		 * @param algorithm
		 *            the algorithm used for the key pair
		 * @return this builder
		 */
		public B algorithm(final String algorithm)
		{
			Objects.requireNonNull(algorithm, "algorithm is marked non-null but is null");
			this.algorithm = algorithm;
			return self();
		}

		/**
		 * Sets the provider of the key pair of the {@link KeyPairInfo} this builder builds
		 *
		 * @param provider
		 *            the provider of the key pair
		 * @return this builder
		 */
		public B provider(final String provider)
		{
			this.provider = provider;
			return self();
		}

		/**
		 * Sets the key size for the key pair of the {@link KeyPairInfo} this builder builds
		 *
		 * @param keySize
		 *            the key size for the key pair
		 * @return this builder
		 */
		public B keySize(final int keySize)
		{
			this.keySize = keySize;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link KeyPairInfo} from the values of this builder
		 *
		 * @return the new {@link KeyPairInfo}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "KeyPairInfo.KeyPairInfoBuilder(eCNamedCurveParameterSpecName="
				+ this.eCNamedCurveParameterSpecName + ", algorithm=" + this.algorithm
				+ ", provider=" + this.provider + ", keySize=" + this.keySize + ")";
		}
	}

	private static final class KeyPairInfoBuilderImpl
		extends
			KeyPairInfo.KeyPairInfoBuilder<KeyPairInfo, KeyPairInfo.KeyPairInfoBuilderImpl>
	{
		private KeyPairInfoBuilderImpl()
		{
		}

		@Override
		protected KeyPairInfo.KeyPairInfoBuilderImpl self()
		{
			return this;
		}

		@Override
		public KeyPairInfo build()
		{
			return new KeyPairInfo(this);
		}
	}

	/**
	 * Creates a new {@link KeyPairInfo} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected KeyPairInfo(final KeyPairInfo.KeyPairInfoBuilder<?, ?> b)
	{
		this.eCNamedCurveParameterSpecName = b.eCNamedCurveParameterSpecName;
		this.algorithm = b.algorithm;
		Objects.requireNonNull(algorithm, "algorithm is marked non-null but is null");
		this.provider = b.provider;
		this.keySize = b.keySize;
	}

	/**
	 * Creates a new, empty builder of {@link KeyPairInfo}
	 *
	 * @return the new builder
	 */
	public static KeyPairInfo.KeyPairInfoBuilder<?, ?> builder()
	{
		return new KeyPairInfo.KeyPairInfoBuilderImpl();
	}

	/**
	 * Creates a new builder that holds the values of this {@link KeyPairInfo}
	 *
	 * @return the new builder
	 */
	public KeyPairInfo.KeyPairInfoBuilder<?, ?> toBuilder()
	{
		return new KeyPairInfo.KeyPairInfoBuilderImpl().$fillValuesFrom(this);
	}

	/**
	 * Returns the name of the EC named curve parameter specification
	 *
	 * @return the name of the EC named curve parameter specification
	 */
	public String getECNamedCurveParameterSpecName()
	{
		return this.eCNamedCurveParameterSpecName;
	}

	/**
	 * Returns the algorithm used for the key pair
	 *
	 * @return the algorithm used for the key pair
	 */
	public String getAlgorithm()
	{
		return this.algorithm;
	}

	/**
	 * Returns the provider of the key pair
	 *
	 * @return the provider of the key pair
	 */
	public String getProvider()
	{
		return this.provider;
	}

	/**
	 * Returns the key size for the key pair
	 *
	 * @return the key size for the key pair
	 */
	public int getKeySize()
	{
		return this.keySize;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof KeyPairInfo other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getECNamedCurveParameterSpecName(),
			other.getECNamedCurveParameterSpecName())
			&& Objects.equals(getAlgorithm(), other.getAlgorithm())
			&& Objects.equals(getProvider(), other.getProvider())
			&& getKeySize() == other.getKeySize();
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getECNamedCurveParameterSpecName(), getAlgorithm(), getProvider(),
			getKeySize());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link KeyPairInfo}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link KeyPairInfo}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof KeyPairInfo;
	}

	@Override
	public String toString()
	{
		return "KeyPairInfo(eCNamedCurveParameterSpecName="
			+ this.getECNamedCurveParameterSpecName() + ", algorithm=" + this.getAlgorithm()
			+ ", provider=" + this.getProvider() + ", keySize=" + this.getKeySize() + ")";
	}
}
