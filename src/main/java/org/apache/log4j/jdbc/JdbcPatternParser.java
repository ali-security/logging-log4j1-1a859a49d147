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

import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.apache.log4j.helpers.PatternConverter;
import org.apache.log4j.helpers.PatternParser;
import org.apache.log4j.spi.LoggingEvent;

/**
 * Translates the SQL statement of a {@link JDBCAppender} into a
 * parameterized statement for {@link PreparedStatement}.
 *
 * <p>Every single quoted literal holding a conversion pattern, such as
 * <code>'%m'</code>, is replaced by a <code>?</code> bind variable whose
 * value is the formatted pattern. Logged data is therefore never part of
 * the SQL text (CVE-2022-23305).
 */
class JdbcPatternParser {
  private static final String QUESTION_MARK = "?";

  private static final char PERCENT_CHAR = '%';

  // NOTE: a capturing group seems to work just as well.
  // However, the atomic group is needed here to prevent StackOverflowError
  // See https://bugs.java.com/bugdatabase/view_bug.do?bug_id=6337993
  private static final Pattern STRING_LITERAL_PATTERN =
    Pattern.compile("'((?>[^']|'')+)'");

  private String lastPattern;
  private String parameterizedSql;
  private final List patternStringRepresentationList = new ArrayList();
  private final List args = new ArrayList();

  JdbcPatternParser() {
  }

  JdbcPatternParser(String insertString) {
    setPattern(insertString);
  }

  public String getParameterizedSql() {
    return parameterizedSql;
  }

  public List getUnmodifiablePatternStringRepresentationList() {
    return Collections.unmodifiableList(patternStringRepresentationList);
  }

  public String toString() {
    return "JdbcPatternParser{sql=" + parameterizedSql
      + ",args=" + patternStringRepresentationList + "}";
  }

  /**
   * Converts '....' literals into bind variables in JDBC.
   * Parsing is skipped when the pattern did not change since the last call.
   */
  void setPattern(String pattern) {
    if (pattern == null) {
      throw new IllegalArgumentException("Null pattern");
    }
    if (pattern.equals(lastPattern)) {
      return;
    }

    patternStringRepresentationList.clear();
    args.clear();
    Matcher m = STRING_LITERAL_PATTERN.matcher(pattern);
    StringBuffer sb = new StringBuffer();
    while (m.find()) {
      String matchedStr = m.group(1);
      if (matchedStr.indexOf(PERCENT_CHAR) == -1) {
        replaceWithMatchedStr(m, sb);
      } else {
        // Replace with bind
        replaceWithBind(m, sb, matchedStr);
      }
    }
    m.appendTail(sb);
    parameterizedSql = sb.toString();
    lastPattern = pattern;
  }

  private void replaceWithMatchedStr(Matcher m, StringBuffer sb) {
    // Just literal, append it as is
    // It can't contain user-provided parts like %m, etc.
    m.appendReplacement(sb, "'$1'");
  }

  private void replaceWithBind(Matcher m, StringBuffer sb, String matchedStr) {
    m.appendReplacement(sb, QUESTION_MARK);
    // We will use prepared statements, so we don't need to escape quotes.
    // And we assume the users had 'That''s a string with quotes' in their configs.
    String literal = matchedStr.replaceAll("''", "'");
    patternStringRepresentationList.add(literal);
    args.add(new PatternParser(literal).parse());
  }

  /**
   * Binds the formatted value of every pattern literal of the statement.
   */
  public void setParameters(PreparedStatement ps, LoggingEvent logEvent)
    throws SQLException {
    for (int i = 0; i < args.size(); i++) {
      PatternConverter head = (PatternConverter) args.get(i);
      String value = buildValueStr(logEvent, head);
      ps.setString(i + 1, value);
    }
  }

  private String buildValueStr(LoggingEvent logEvent, PatternConverter head) {
    StringBuffer buffer = new StringBuffer();
    PatternConverter c = head;
    while (c != null) {
      c.format(buffer, logEvent);
      c = c.next;
    }
    return buffer.toString();
  }
}
