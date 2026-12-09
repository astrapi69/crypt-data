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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.module.ModuleDescriptor;
import java.lang.module.ModuleFinder;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import io.github.astrapi69.crypt.data.model.KeyModel;

/**
 * Checks the module descriptor of this library against the jars a consumer gets with it at run
 * time. A module the descriptor requires without {@code static} has to be there when the module is
 * resolved; a compile-only dependency is not, and the test run's class path holds the runtime
 * dependencies and none of the compile-only ones
 */
public class ModuleRequirementsTest
{

	private static final String MODULE_NAME = "io.github.astrapisixtynine.crypt.data";

	private static ModuleDescriptor descriptorOfThisLibrary() throws IOException, URISyntaxException
	{
		Path mainOutput = Path
			.of(KeyModel.class.getProtectionDomain().getCodeSource().getLocation().toURI());
		assertTrue(Files.isDirectory(mainOutput),
			"the classes of the library are expected in a directory, found " + mainOutput);
		try (InputStream descriptor = Files.newInputStream(mainOutput.resolve("module-info.class")))
		{
			return ModuleDescriptor.read(descriptor);
		}
	}

	private static ModuleFinder jarsOnTheRuntimeClassPath()
	{
		Path[] jars = Arrays.stream(System.getProperty("java.class.path").split(File.pathSeparator))
			.filter(entry -> entry.endsWith(".jar")).map(Path::of).toArray(Path[]::new);
		return ModuleFinder.of(jars);
	}

	private static List<String> requiredModulesNoRuntimeJarProvides()
		throws IOException, URISyntaxException
	{
		ModuleFinder systemModules = ModuleFinder.ofSystem();
		ModuleFinder runtimeJars = jarsOnTheRuntimeClassPath();
		return descriptorOfThisLibrary().requires().stream()
			.filter(requirement -> !requirement.modifiers()
				.contains(ModuleDescriptor.Requires.Modifier.STATIC))
			.map(ModuleDescriptor.Requires::name).filter(name -> systemModules.find(name).isEmpty())
			.filter(name -> runtimeJars.find(name).isEmpty()).sorted().toList();
	}

	/**
	 * The descriptor is the one of this library
	 *
	 * @throws Exception
	 *             when the descriptor cannot be read
	 */
	@Test
	public void theDescriptorReadIsTheOneOfThisLibrary() throws Exception
	{
		assertEquals(MODULE_NAME, descriptorOfThisLibrary().name());
	}

	/**
	 * Every module the descriptor requires without {@code static} is a system module or comes with
	 * this library as a runtime jar, so a consumer on the module path resolves the library with
	 * what it gets
	 *
	 * @throws Exception
	 *             when the descriptor cannot be read
	 */
	@Test
	public void everyModuleRequiredAtRunTimeIsThere() throws Exception
	{
		assertEquals(List.of(), requiredModulesNoRuntimeJarProvides());
	}

	/**
	 * lombok is needed to compile the library and not to run it, so the descriptor requires it with
	 * {@code static}
	 *
	 * @throws Exception
	 *             when the descriptor cannot be read
	 */
	@Test
	public void lombokIsRequiredOnlyToCompile() throws Exception
	{
		Set<ModuleDescriptor.Requires.Modifier> lombokModifiers = descriptorOfThisLibrary()
			.requires().stream().filter(requirement -> requirement.name().equals("lombok"))
			.map(ModuleDescriptor.Requires::modifiers).findFirst().orElseThrow();

		assertEquals(Set.of(ModuleDescriptor.Requires.Modifier.STATIC), lombokModifiers);
	}

}
