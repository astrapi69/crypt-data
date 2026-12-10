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

/**
 * The class {@link CryptObjectDecorator} holds a prefix and a suffix that can decorate an crypt
 * object
 *
 * @param <T>
 *            the generic type of the prefix and the suffix
 */
public class CryptObjectDecorator<T>
{
	/**
	 * The prefix for the crypt object
	 */
	private final T prefix;

	/**
	 * The suffix for the crypt object
	 */
	private final T suffix;

	/**
	 * The builder of {@link CryptObjectDecorator}, which a subclass extends through its type
	 * parameters
	 *
	 * @param <T>
	 *            the generic type of the prefix and the suffix
	 * @param <C>
	 *            the type of the {@link CryptObjectDecorator} this builder builds
	 * @param <B>
	 *            the type of this builder, which its setting methods return
	 */
	public static abstract class CryptObjectDecoratorBuilder<T, C extends CryptObjectDecorator<T>, B extends CryptObjectDecorator.CryptObjectDecoratorBuilder<T, C, B>>
	{
		/**
		 * Creates a new builder; {@link CryptObjectDecorator#builder()} returns one, and a subclass
		 * of {@link CryptObjectDecorator} builds its own through it
		 */
		public CryptObjectDecoratorBuilder()
		{
		}

		private T prefix;

		private T suffix;

		/**
		 * Sets the prefix for the crypt object of the {@link CryptObjectDecorator} this builder
		 * builds
		 *
		 * @param prefix
		 *            the prefix for the crypt object
		 * @return this builder
		 */
		public B prefix(final T prefix)
		{
			Objects.requireNonNull(prefix, "prefix is marked non-null but is null");
			this.prefix = prefix;
			return self();
		}

		/**
		 * Sets the suffix for the crypt object of the {@link CryptObjectDecorator} this builder
		 * builds
		 *
		 * @param suffix
		 *            the suffix for the crypt object
		 * @return this builder
		 */
		public B suffix(final T suffix)
		{
			Objects.requireNonNull(suffix, "suffix is marked non-null but is null");
			this.suffix = suffix;
			return self();
		}

		/**
		 * Returns this builder as the type its setting methods return
		 *
		 * @return this builder
		 */
		protected abstract B self();

		/**
		 * Builds a new {@link CryptObjectDecorator} from the values of this builder
		 *
		 * @return the new {@link CryptObjectDecorator}
		 */
		public abstract C build();

		@Override
		public String toString()
		{
			return "CryptObjectDecorator.CryptObjectDecoratorBuilder(prefix=" + this.prefix
				+ ", suffix=" + this.suffix + ")";
		}
	}

	private static final class CryptObjectDecoratorBuilderImpl<T>
		extends
			CryptObjectDecorator.CryptObjectDecoratorBuilder<T, CryptObjectDecorator<T>, CryptObjectDecorator.CryptObjectDecoratorBuilderImpl<T>>
	{
		private CryptObjectDecoratorBuilderImpl()
		{
		}

		@Override
		protected CryptObjectDecorator.CryptObjectDecoratorBuilderImpl<T> self()
		{
			return this;
		}

		@Override
		public CryptObjectDecorator<T> build()
		{
			return new CryptObjectDecorator<T>(this);
		}
	}

	/**
	 * Creates a new {@link CryptObjectDecorator} from the values of the given builder
	 *
	 * @param b
	 *            the builder that holds the values
	 */
	protected CryptObjectDecorator(
		final CryptObjectDecorator.CryptObjectDecoratorBuilder<T, ?, ?> b)
	{
		this.prefix = b.prefix;
		Objects.requireNonNull(prefix, "prefix is marked non-null but is null");
		this.suffix = b.suffix;
		Objects.requireNonNull(suffix, "suffix is marked non-null but is null");
	}

	/**
	 * Creates a new, empty builder of {@link CryptObjectDecorator}
	 *
	 * @param <T>
	 *            the generic type of the prefix and the suffix
	 * @return the new builder
	 */
	public static <T> CryptObjectDecorator.CryptObjectDecoratorBuilder<T, ?, ?> builder()
	{
		return new CryptObjectDecorator.CryptObjectDecoratorBuilderImpl<T>();
	}

	/**
	 * Returns the prefix for the crypt object
	 *
	 * @return the prefix for the crypt object
	 */
	public T getPrefix()
	{
		return this.prefix;
	}

	/**
	 * Returns the suffix for the crypt object
	 *
	 * @return the suffix for the crypt object
	 */
	public T getSuffix()
	{
		return this.suffix;
	}

	@Override
	public boolean equals(final Object o)
	{
		if (o == this)
		{
			return true;
		}
		if (!(o instanceof CryptObjectDecorator<?> other) || !other.canEqual(this))
		{
			return false;
		}
		return Objects.equals(getPrefix(), other.getPrefix())
			&& Objects.equals(getSuffix(), other.getSuffix());
	}

	@Override
	public int hashCode()
	{
		return Objects.hash(getPrefix(), getSuffix());
	}

	/**
	 * Whether the given object can be equal to this one, which holds for an instance of
	 * {@link CryptObjectDecorator}; a subclass that adds state overrides it
	 *
	 * @param other
	 *            the other object
	 * @return true if the other object is an instance of {@link CryptObjectDecorator}
	 */
	protected boolean canEqual(final Object other)
	{
		return other instanceof CryptObjectDecorator;
	}

	@Override
	public String toString()
	{
		return "CryptObjectDecorator(prefix=" + this.getPrefix() + ", suffix=" + this.getSuffix()
			+ ")";
	}
}
