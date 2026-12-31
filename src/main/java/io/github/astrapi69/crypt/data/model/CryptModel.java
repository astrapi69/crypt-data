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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

import io.github.astrapi69.crypt.api.algorithm.Algorithm;

/**
 * The class {@link CryptModel} holds data for the encryption or decryption process.
 *
 * @param <C>
 *            the generic type of the cipher
 * @param <K>
 *            the generic type of the key
 * @param <T>
 *            the generic type of the decorator objects
 */
public class CryptModel<C, K, T> implements Serializable
{
	/**
	 * The Constant serialVersionUID.
	 */
	private static final long serialVersionUID = 1L;

	/**
	 * The algorithm.
	 */
	private Algorithm algorithm;

	/**
	 * The cipher.
	 */
	private C cipher;

	/**
	 * The decorators for the crypt object
	 */
	private List<CryptObjectDecorator<T>> decorators;

	/**
	 * The flag initialized that indicates if the cipher is initialized.
	 */
	private boolean initialized;

	/**
	 * The iteration count.
	 */
	private Integer iterationCount;

	/**
	 * The key. Can be a string like password or an object like public or private key
	 */
	private K key;

	/**
	 * The operation mode that indicates if an encryption or decryption process will start.
	 */
	private int operationMode;

	/**
	 * The salt byte array.
	 */
	private byte[] salt;

	/**
	 * Factory method for create a new {@link CryptModel} from the given key
	 *
	 * @param <C>
	 *            the generic type of the cipher
	 * @param <K>
	 *            the generic type of the key
	 * @param <T>
	 *            the generic type of the decorator objects
	 * @param key
	 *            the key
	 * @return the new created {@link CryptModel} object
	 */
	public static <C, K, T> CryptModel<C, K, T> of(K key)
	{
		return CryptModel.<C, K, T> builder().key(key).build();
	}

	/**
	 * The builder of {@link CryptModel}, which a subclass extends through its type parameters
	 *
	 * @param <C>
	 *            the generic type of the cipher
	 * @param <K>
	 *            the generic type of the key
	 * @param <T>
	 *            the generic type of the decorator objects
	 * @param <C2>
	 *            the type of the {@link CryptModel} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class CryptModelBuilder<C, K, T, C2 extends CryptModel<C, K, T>, B extends CryptModel.CryptModelBuilder<C, K, T, C2, B>>
	{
		/**
		 * Creates a new builder; {@link CryptModel#builder()} returns one, and a subclass of
		 * {@link CryptModel} builds its own through it
		 */
		public CryptModelBuilder()
		{
		}

		private Algorithm algorithm;

		private C cipher;

		private ArrayList<CryptObjectDecorator<T>> decorators;

		private boolean initialized;

		private Integer iterationCount;

		private K key;

		private int operationMode;

		private byte[] salt;

		/**
		 * Takes every value of the given instance into this builder
		 *
		 * @param instance
		 *            the instance whose values this builder takes
		 * @return this builder
		 */
		protected B $fillValuesFrom(final C2 instance)
		{
			CryptModel.CryptModelBuilder.$fillValuesFromInstanceIntoBuilder(instance, this);
			return self();
		}

		private static <C, K, T> void $fillValuesFromInstanceIntoBuilder(
			final CryptModel<C, K, T> instance, final CryptModel.CryptModelBuilder<C, K, T, ?, ?> b)
		{
			b.algorithm(instance.algorithm);
			b.cipher(instance.cipher);
			b.decorators(instance.decorators == null
				? Collections.<CryptObjectDecorator<T>> emptyList()
				: instance.decorators);
			b.initialized(instance.initialized);
			b.iterationCount(instance.iterationCount);
			b.key(instance.key);
			b.operationMode(instance.operationMode);
			b.salt(instance.salt);
		}

		/**
		 * Sets the algorithm of the {@link CryptModel} this builder builds
		 *
		 * @param algorithm
		 *            the algorithm
		 * @return this builder
		 */
		public B algorithm(final Algorithm algorithm)
		{
			this.algorithm = algorithm;
			return self();
		}

		/**
		 * Sets the cipher of the {@link CryptModel} this builder builds
		 *
		 * @param cipher
		 *            the cipher
		 * @return this builder
		 */
		public B cipher(final C cipher)
		{
			this.cipher = cipher;
			return self();
		}

		/**
		 * Adds one decorator to the decorators of the {@link CryptModel} this builder builds
		 *
		 * @param decorator
		 *            the decorator to add
		 * @return this builder
		 */
		public B decorator(final CryptObjectDecorator<T> decorator)
		{
			if (this.decorators == null)
			{
				this.decorators = new ArrayList<CryptObjectDecorator<T>>();
			}
			this.decorators.add(decorator);
			return self();
		}

		/**
		 * Adds the given decorators to the decorators of the {@link CryptModel} this builder builds
		 *
		 * @param decorators
		 *            the decorators to add, not null
		 * @return this builder
		 */
		public B decorators(final Collection<? extends CryptObjectDecorator<T>> decorators)
		{
			Objects.requireNonNull(decorators, "decorators cannot be null");
			if (this.decorators == null)
			{
				this.decorators = new ArrayList<CryptObjectDecorator<T>>();
			}
			this.decorators.addAll(decorators);
			return self();
		}

		/**
		 * Removes every decorator this builder holds
		 *
		 * @return this builder
		 */
		public B clearDecorators()
		{
			if (this.decorators != null)
			{
				this.decorators.clear();
			}
			return self();
		}

		/**
		 * Sets the flag that indicates whether the cipher is initialized of the {@link CryptModel}
		 * this builder builds
		 *
		 * @param initialized
		 *            the flag that indicates whether the cipher is initialized
		 * @return this builder
		 */
		public B initialized(final boolean initialized)
		{
			this.initialized = initialized;
			return self();
		}

		/**
		 * Sets the iteration count of the {@link CryptModel} this builder builds
		 *
		 * @param iterationCount
		 *            the iteration count
		 * @return this builder
		 */
		public B iterationCount(final Integer iterationCount)
		{
			this.iterationCount = iterationCount;
			return self();
		}

		/**
		 * Sets the key, a string such as a password or an object such as a public or private key of
		 * the {@link CryptModel} this builder builds
		 *
		 * @param key
		 *            the key, a string such as a password or an object such as a public or private
		 *            key
		 * @return this builder
		 */
		public B key(final K key)
		{
			this.key = key;
			return self();
		}

		/**
		 * Sets the operation mode, which says whether an encryption or a decryption starts of the
		 * {@link CryptModel} this builder builds
		 *
		 * @param operationMode
		 *            the operation mode, which says whether an encryption or a decryption starts
		 * @return this builder
		 */
		public B operationMode(final int operationMode)
		{
			this.operationMode = operationMode;
			return self();
		}

		/**
		 * Sets the salt byte array of the {@link CryptModel} this builder builds
		 *
		 * @param salt
		 *            the salt byte array
		 * @return this builder
		 */
		public B salt(final byte[] salt)
		{
			this.salt = salt;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link CryptModel} from the values of this builder
		 *
		 * @return the new {@link CryptModel}
		 */
		public abstract C2 build();

		/**
		 * Returns how the cipher is set up as text; the key, which can be a password, and the salt
		 * are left out, since such a text ends up in log files and error messages
		 *
		 * @return the text without the key and the salt
		 */
		@Override
		public String toString()
		{
			return "CryptModel.CryptModelBuilder(algorithm=" + this.algorithm + ", cipher="
				+ this.cipher + ", decorators=" + this.decorators + ", initialized="
				+ this.initialized + ", iterationCount=" + this.iterationCount + ", operationMode="
				+ this.operationMode + ")";
		}
	}

	private static final class CryptModelBuilderImpl<C, K, T>
		extends
			CryptModel.CryptModelBuilder<C, K, T, CryptModel<C, K, T>, CryptModel.CryptModelBuilderImpl<C, K, T>>
	{
		private CryptModelBuilderImpl()
		{
		}

		@Override
		protected CryptModel.CryptModelBuilderImpl<C, K, T> self()
		{
			return this;
		}

		@Override
		public CryptModel<C, K, T> build()
		{
			return new CryptModel<C, K, T>(this);
		}
	}

	/**
	 * Creates a new {@link CryptModel} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected CryptModel(final CryptModel.CryptModelBuilder<C, K, T, ?, ?> b)
	{
		this.algorithm = b.algorithm;
		this.cipher = b.cipher;
		List<CryptObjectDecorator<T>> decorators;
		switch (b.decorators == null ? 0 : b.decorators.size())
		{
			case 0 :
				decorators = Collections.emptyList();
				break;
			case 1 :
				decorators = Collections.singletonList(b.decorators.get(0));
				break;
			default :
				decorators = Collections
					.unmodifiableList(new ArrayList<CryptObjectDecorator<T>>(b.decorators));
		}
		this.decorators = decorators;
		this.initialized = b.initialized;
		this.iterationCount = b.iterationCount;
		this.key = b.key;
		this.operationMode = b.operationMode;
		this.salt = b.salt;
	}

	/**
	 * Creates a new, empty builder of {@link CryptModel}
	 *
	 * @param <C>
	 *            the generic type of the cipher
	 * @param <K>
	 *            the generic type of the key
	 * @param <T>
	 *            the generic type of the decorator objects
	 * @return the new builder
	 */
	public static <C, K, T> CryptModel.CryptModelBuilder<C, K, T, ?, ?> builder()
	{
		return new CryptModel.CryptModelBuilderImpl<C, K, T>();
	}

	/**
	 * Creates a new builder that holds the values of this {@link CryptModel}
	 *
	 * @return the new builder
	 */
	public CryptModel.CryptModelBuilder<C, K, T, ?, ?> toBuilder()
	{
		return new CryptModel.CryptModelBuilderImpl<C, K, T>().$fillValuesFrom(this);
	}

	/**
	 * Returns the algorithm
	 *
	 * @return the algorithm
	 */
	public Algorithm getAlgorithm()
	{
		return this.algorithm;
	}

	/**
	 * Returns the cipher
	 *
	 * @return the cipher
	 */
	public C getCipher()
	{
		return this.cipher;
	}

	/**
	 * Returns the decorators for the crypt object
	 *
	 * @return the decorators for the crypt object
	 */
	public List<CryptObjectDecorator<T>> getDecorators()
	{
		return this.decorators;
	}

	/**
	 * Returns the flag that indicates whether the cipher is initialized
	 *
	 * @return the flag that indicates whether the cipher is initialized
	 */
	public boolean isInitialized()
	{
		return this.initialized;
	}

	/**
	 * Returns the iteration count
	 *
	 * @return the iteration count
	 */
	public Integer getIterationCount()
	{
		return this.iterationCount;
	}

	/**
	 * Returns the key, a string such as a password or an object such as a public or private key
	 *
	 * @return the key, a string such as a password or an object such as a public or private key
	 */
	public K getKey()
	{
		return this.key;
	}

	/**
	 * Returns the operation mode, which says whether an encryption or a decryption starts
	 *
	 * @return the operation mode, which says whether an encryption or a decryption starts
	 */
	public int getOperationMode()
	{
		return this.operationMode;
	}

	/**
	 * Returns the salt byte array
	 *
	 * @return the salt byte array
	 */
	public byte[] getSalt()
	{
		return this.salt;
	}

	/**
	 * Sets the algorithm
	 *
	 * @param algorithm
	 *            the algorithm
	 */
	public void setAlgorithm(final Algorithm algorithm)
	{
		this.algorithm = algorithm;
	}

	/**
	 * Sets the cipher
	 *
	 * @param cipher
	 *            the cipher
	 */
	public void setCipher(final C cipher)
	{
		this.cipher = cipher;
	}

	/**
	 * Sets the decorators for the crypt object
	 *
	 * @param decorators
	 *            the decorators for the crypt object
	 */
	public void setDecorators(final List<CryptObjectDecorator<T>> decorators)
	{
		this.decorators = decorators;
	}

	/**
	 * Sets the flag that indicates whether the cipher is initialized
	 *
	 * @param initialized
	 *            the flag that indicates whether the cipher is initialized
	 */
	public void setInitialized(final boolean initialized)
	{
		this.initialized = initialized;
	}

	/**
	 * Sets the iteration count
	 *
	 * @param iterationCount
	 *            the iteration count
	 */
	public void setIterationCount(final Integer iterationCount)
	{
		this.iterationCount = iterationCount;
	}

	/**
	 * Sets the key, a string such as a password or an object such as a public or private key
	 *
	 * @param key
	 *            the key, a string such as a password or an object such as a public or private key
	 */
	public void setKey(final K key)
	{
		this.key = key;
	}

	/**
	 * Sets the operation mode, which says whether an encryption or a decryption starts
	 *
	 * @param operationMode
	 *            the operation mode, which says whether an encryption or a decryption starts
	 */
	public void setOperationMode(final int operationMode)
	{
		this.operationMode = operationMode;
	}

	/**
	 * Sets the salt byte array
	 *
	 * @param salt
	 *            the salt byte array
	 */
	public void setSalt(final byte[] salt)
	{
		this.salt = salt;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof CryptModel<?, ?, ?> other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getAlgorithm(), other.getAlgorithm())
			&& Objects.equals(getCipher(), other.getCipher())
			&& Objects.equals(getDecorators(), other.getDecorators())
			&& isInitialized() == other.isInitialized()
			&& Objects.equals(getIterationCount(), other.getIterationCount())
			&& Objects.equals(getKey(), other.getKey())
			&& getOperationMode() == other.getOperationMode()
			&& Arrays.equals(getSalt(), other.getSalt());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getAlgorithm(), getCipher(), getDecorators(), isInitialized(),
			getIterationCount(), getKey(), getOperationMode(), Arrays.hashCode(getSalt()));
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link CryptModel}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link CryptModel}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof CryptModel;
	}

	/**
	 * Returns how the cipher is set up as text; the key, which can be a password, and the salt are
	 * left out, since such a text ends up in log files and error messages
	 *
	 * @return the text without the key and the salt
	 */
	@Override
	public String toString()
	{
		return "CryptModel(algorithm=" + this.getAlgorithm() + ", cipher=" + this.getCipher()
			+ ", decorators=" + this.getDecorators() + ", initialized=" + this.isInitialized()
			+ ", iterationCount=" + this.getIterationCount() + ", operationMode="
			+ this.getOperationMode() + ")";
	}

	/**
	 * Creates a new {@link CryptModel} in which no field is set
	 */
	public CryptModel()
	{
	}

	/**
	 * Creates a new {@link CryptModel} from the given values
	 *
	 * @param algorithm
	 *            the algorithm
	 * @param cipher
	 *            the cipher
	 * @param decorators
	 *            the decorators for the crypt object
	 * @param initialized
	 *            the flag that indicates whether the cipher is initialized
	 * @param iterationCount
	 *            the iteration count
	 * @param key
	 *            the key, a string such as a password or an object such as a public or private key
	 * @param operationMode
	 *            the operation mode, which says whether an encryption or a decryption starts
	 * @param salt
	 *            the salt byte array
	 */
	public CryptModel(final Algorithm algorithm, final C cipher,
		final List<CryptObjectDecorator<T>> decorators, final boolean initialized,
		final Integer iterationCount, final K key, final int operationMode, final byte[] salt)
	{
		this.algorithm = algorithm;
		this.cipher = cipher;
		this.decorators = decorators;
		this.initialized = initialized;
		this.iterationCount = iterationCount;
		this.key = key;
		this.operationMode = operationMode;
		this.salt = salt;
	}
}
