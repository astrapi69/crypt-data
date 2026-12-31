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
package io.github.astrapi69.crypt.data;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

/**
 * The file descriptors this process has open, read from {@code /proc/self/fd}: a file that was
 * opened and not closed is seen there directly, instead of being inferred from a total number. Only
 * Linux has that directory, so a test asks {@link #canBeCounted()} first
 */
public final class OpenDescriptors
{

	/** The directory the running process exposes its open file descriptors under, on Linux */
	private static final Path PROC_SELF_FD = Path.of("/proc/self/fd");

	private OpenDescriptors()
	{
	}

	/**
	 * Tells whether this machine shows its open descriptors
	 *
	 * @return true on Linux
	 */
	public static boolean canBeCounted()
	{
		return Files.isDirectory(PROC_SELF_FD);
	}

	/**
	 * Counts the descriptors this process currently has open on the given file.
	 *
	 * @param file
	 *            the resolved real path of the file to look for
	 * @return the number of open descriptors pointing at that file
	 * @throws IOException
	 *             if the descriptor directory cannot be listed
	 */
	public static long openDescriptorsFor(final Path file) throws IOException
	{
		try (Stream<Path> descriptors = Files.list(PROC_SELF_FD))
		{
			List<Path> targets = descriptors.map(OpenDescriptors::linkTarget)
				.filter(target -> target != null).toList();
			return targets.stream().filter(file::equals).count();
		}
	}

	/**
	 * Resolves one entry of the descriptor directory to the file it points at. Descriptors come and
	 * go while the directory is being listed, so an entry that has already vanished is reported as
	 * no target rather than failing the whole scan.
	 *
	 * @param descriptor
	 *            the entry below {@code /proc/self/fd}
	 * @return the file the descriptor points at, or null if it cannot be resolved
	 */
	private static Path linkTarget(final Path descriptor)
	{
		try
		{
			return Files.readSymbolicLink(descriptor);
		}
		catch (final IOException | UncheckedIOException vanished)
		{
			return null;
		}
	}
}
