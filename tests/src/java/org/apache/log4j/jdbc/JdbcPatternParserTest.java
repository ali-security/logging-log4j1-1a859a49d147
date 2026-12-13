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
package org.apache.log4j.jdbc;

import java.util.Arrays;

import junit.framework.TestCase;

/**
 * Tests the translation of JDBCAppender statements into parameterized
 * statements, see CVE-2022-23305.
 */
public class JdbcPatternParserTest extends TestCase {

  public JdbcPatternParserTest(final String name) {
    super(name);
  }

  public void testSingleQuotesAndSpaces() {
    assertParserState(
      "INSERT INTO A1 (TITLE3) VALUES ( '%d', '%t', '%-5p', ' ''%c',  '%x', '  -  %m%n ' )",
      "INSERT INTO A1 (TITLE3) VALUES ( ?, ?, ?, ?,  ?, ? )",
      new String[] {"%d", "%t", "%-5p", " '%c", "%x", "  -  %m%n "});
  }

  public void testWithLiteralsAndSingleQuotes() {
    String prefix = "INSERT INTO A1 (TITLE3) VALUES ( ' aString', 'anotherString with '' xyz'";
    assertParserState(
      prefix + ", 'message: %m')",
      prefix + ", ?)",
      new String[] {"message: %m"});
  }

  public void testMixedPatterns() {
    assertParserState(
      "INSERT INTO A1 (TITLE3) VALUES ( '%d', '%d', '%-5p', ' %c',  '%x', '  -  %m%n' )",
      "INSERT INTO A1 (TITLE3) VALUES ( ?, ?, ?, ?,  ?, ? )",
      new String[] {"%d", "%d", "%-5p", " %c", "%x", "  -  %m%n"});
  }

  public void testSingleLumpedValue() {
    assertParserState(
      "INSERT INTO A1 (TITLE3) VALUES ( ' %d  -  %c %-5p %c %x  -  %m%n ' )",
      "INSERT INTO A1 (TITLE3) VALUES ( ? )",
      new String[] {" %d  -  %c %-5p %c %x  -  %m%n "});
  }

  public void testToString() {
    JdbcPatternParser parser = new JdbcPatternParser(
      "INSERT INTO A1 (TITLE3) VALUES ( ' just string literal', 'another literal with quotes '' asdf', 'message: %m')");
    assertEquals(
      "JdbcPatternParser{sql=INSERT INTO A1 (TITLE3) VALUES ( ' just string literal', 'another literal with quotes '' asdf', ?),args=[message: %m]}",
      parser.toString());
  }

  /**
   * A parser reused for another pattern must forget the previous binds.
   */
  public void testSetPatternReplacesPreviousState() {
    JdbcPatternParser parser = new JdbcPatternParser();
    parser.setPattern("insert into logs(level,message) values('%p','%m')");
    assertEquals("insert into logs(level,message) values(?,?)",
                 parser.getParameterizedSql());

    parser.setPattern("insert into logs(message) values('%m')");
    assertEquals("insert into logs(message) values(?)",
                 parser.getParameterizedSql());
    assertEquals(Arrays.asList(new String[] {"%m"}),
                 parser.getUnmodifiablePatternStringRepresentationList());
  }

  /**
   * No conversion pattern may stay in the SQL text: their formatted
   * values would be under the control of whoever supplies logged data.
   */
  public void testNoPatternLiteralRemainsInSql() {
    JdbcPatternParser parser = new JdbcPatternParser(
      "insert into logs(level,location,message,message2) values('%p','%c','%m', ' %c %p %m')");
    assertEquals("insert into logs(level,location,message,message2) values(?,?,?, ?)",
                 parser.getParameterizedSql());
    assertEquals(-1, parser.getParameterizedSql().indexOf('%'));
  }

  public void testNullPattern() {
    try {
      new JdbcPatternParser(null);
      fail("IllegalArgumentException expected");
    } catch (IllegalArgumentException expected) {
    }
  }

  private void assertParserState(final String input,
                                 final String expectedSql,
                                 final String[] expectedArgs) {
    JdbcPatternParser parser = new JdbcPatternParser(input);
    assertEquals(expectedSql, parser.getParameterizedSql());
    assertEquals(Arrays.asList(expectedArgs),
                 parser.getUnmodifiablePatternStringRepresentationList());
  }
}
