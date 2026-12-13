/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.log4j.nt;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

import junit.framework.Test;
import junit.framework.TestCase;
import junit.framework.TestSuite;


/**
 * DLL preloading regression test for NTEventLogAppender.
 *
 * <p>NTEventLogAppender loads its native library once, from its static
 * initializer, so this suite must run in its own JVM before anything else
 * touches the class. The NTEventLogAppenderDllPath target in tests/build.xml
 * forks a JVM whose java.library.path is a directory this test plants rogue
 * NTEventLogAppender libraries into, as an attacker controlling a directory
 * on the library search path would.
 *
 * <p>With the absolute path configured through
 * {@link NTEventLogAppender#DLL_PATH_PROPERTY}, the appender must load that
 * library and never consult the search path. Once the class is initialized,
 * the {@link NTEventLogAppenderTest} cases run in the same JVM.
 */
public class NTEventLogAppenderDllPathTest extends TestCase {

  /**
   * Libraries shipped with the JDK that are not loaded at startup and are
   * safe to load into any JVM; one of them stands in for the trusted DLL.
   */
  private static final String[] TRUSTED_LIBRARY_CANDIDATES = new String[] {
      "jaas_unix", "jaas_nt", "j2pkcs11", "verify", "attach", "management" };

  public NTEventLogAppenderDllPathTest(final String name) {
    super(name);
  }

  public static Test suite() {
    TestSuite suite = new TestSuite();
    suite.addTest(new NTEventLogAppenderDllPathTest(
        "testConfiguredAbsolutePathBypassesLibrarySearchPath"));
    suite.addTestSuite(NTEventLogAppenderTest.class);
    return suite;
  }

  /**
   * Rogue NTEventLogAppender libraries planted on java.library.path must not
   * be loaded when log4j.nteventlog.dll.path names an absolute, existing DLL.
   */
  public void testConfiguredAbsolutePathBypassesLibrarySearchPath() throws Exception {
    File searchDir = getLibrarySearchDir();
    File rogue = plantRogueLibrary(searchDir, "NTEventLogAppender");
    File rogueArch = plantRogueLibrary(searchDir,
        "NTEventLogAppender." + System.getProperty("os.arch"));
    File trusted = findTrustedLibrary();

    System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, trusted.getAbsolutePath());
    try {
      Class.forName("org.apache.log4j.nt.NTEventLogAppender");
      assertEquals(trusted.getAbsolutePath(), NTEventLogAppender.resolveConfiguredDllPath());
    } catch (LinkageError e) {
      fail("NTEventLogAppender searched " + searchDir + " (holding planted "
          + rogue.getName() + " and " + rogueArch.getName() + ") instead of loading "
          + trusted + " from " + NTEventLogAppender.DLL_PATH_PROPERTY + ": " + e);
    } finally {
      System.getProperties().remove(NTEventLogAppender.DLL_PATH_PROPERTY);
    }
  }

  private static File getLibrarySearchDir() {
    String libraryPath = System.getProperty("java.library.path");
    assertNotNull("java.library.path is not set", libraryPath);
    File dir = new File(libraryPath.split(File.pathSeparator)[0]).getAbsoluteFile();
    dir.mkdirs();
    assertTrue("cannot create " + dir, dir.isDirectory());
    return dir;
  }

  /**
   * Writes a file that is not a loadable library under the platform file
   * name of libName, so loading it from the search path fails.
   */
  private static File plantRogueLibrary(final File dir, final String libName)
      throws IOException {
    File rogue = new File(dir, System.mapLibraryName(libName));
    rogue.deleteOnExit();
    FileOutputStream os = new FileOutputStream(rogue);
    try {
      os.write("not a library".getBytes("US-ASCII"));
    } finally {
      os.close();
    }
    return rogue;
  }

  private static File findTrustedLibrary() {
    String bootLibraryPath = System.getProperty("sun.boot.library.path");
    assertNotNull("sun.boot.library.path is not set", bootLibraryPath);
    String[] dirs = bootLibraryPath.split(File.pathSeparator);
    for (int i = 0; i < TRUSTED_LIBRARY_CANDIDATES.length; i++) {
      String fileName = System.mapLibraryName(TRUSTED_LIBRARY_CANDIDATES[i]);
      for (int j = 0; j < dirs.length; j++) {
        File candidate = new File(dirs[j], fileName).getAbsoluteFile();
        if (candidate.isFile()) {
          return candidate;
        }
      }
    }
    fail("no JDK library to load found in " + bootLibraryPath);
    return null;
  }
}
