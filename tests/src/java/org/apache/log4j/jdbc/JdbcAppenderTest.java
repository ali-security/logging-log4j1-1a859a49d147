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

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import junit.framework.TestCase;

import org.apache.log4j.LogManager;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.NDC;
import org.apache.log4j.PatternLayout;
import org.apache.log4j.PropertyConfigurator;
import org.apache.log4j.VectorErrorHandler;
import org.apache.log4j.spi.ErrorCode;
import org.apache.log4j.xml.XLevel;

/**
 * Tests JDBCAppender against an in-memory H2 database,
 * including the SQL injection of CVE-2022-23305.
 */
public class JdbcAppenderTest extends TestCase {
  private static final String URL = "jdbc:h2:mem:test_db";

  private static final String CATEGORY = "org.apache.log4j.jdbc.JdbcAppenderTest";

  /**
   * Payload closing the value list of the statement and appending a
   * forged row; the rest of the statement is commented out.
   */
  private static final String INJECTION = "x','y'),('F','f','f','f')--";

  // Closing the last connection to "in-memory h2" removes the database
  // So we keep the connection during the test
  // The logger opens its own connection
  private Connection con;

  private final Logger logger = Logger.getLogger(JdbcAppenderTest.class);

  public JdbcAppenderTest(final String name) {
    super(name);
  }

  public void setUp() throws Exception {
    // Explicitly load the H2 driver
    Class.forName("org.h2.Driver");
    con = DriverManager.getConnection(URL);
    Statement st = con.createStatement();
    try {
      st.execute(
        "create table logs(level varchar(100),location varchar(100),message varchar(100),message2 varchar(100))");
    } finally {
      st.close();
    }
  }

  public void tearDown() throws SQLException {
    LogManager.shutdown();
    MDC.remove("user");
    NDC.remove();
    con.close();
  }

  public void testVerifyJdbcBufferSize1() throws SQLException {
    PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");

    String oldThreadName = Thread.currentThread().getName();
    try {
      Thread.currentThread().setName("main");
      logger.debug("message with ' quote");
      assertEquals("batchSize=1, so messages should be added immediately",
        "DEBUG; " + CATEGORY + "; message with ' quote;  " + CATEGORY + " DEBUG message with ' quote\n",
        joinSorted(getMessagesFromDatabase()));

      logger.fatal("message with \" quote");

      assertEquals("batchSize=1, so two messages should be in DB after two logging calls",
        "DEBUG; " + CATEGORY + "; message with ' quote;  " + CATEGORY + " DEBUG message with ' quote\n"
          + "FATAL; " + CATEGORY + "; message with \" quote;  " + CATEGORY + " FATAL message with \" quote\n",
        joinSorted(getMessagesFromDatabase()));
    } finally {
      Thread.currentThread().setName(oldThreadName);
    }
  }

  public void testVerifyJdbcBufferSize2() throws SQLException {
    PropertyConfigurator.configure("input/jdbc_h2_bufferSize2.properties");

    String oldThreadName = Thread.currentThread().getName();
    try {
      Thread.currentThread().setName("main");
      logger.log(XLevel.TRACE, "xtrace message");
      logger.debug("message with ' quote");
      logger.info("message with \" quote");
      logger.warn("?");
      // bufferSize=2, so this messsage won't yet be stored to the db
      logger.error("m4");

      assertEquals(
        "DEBUG; " + CATEGORY + "; message with ' quote;  " + CATEGORY + " DEBUG message with ' quote\n"
          + "INFO; " + CATEGORY + "; message with \" quote;  " + CATEGORY + " INFO message with \" quote\n"
          + "TRACE; " + CATEGORY + "; xtrace message;  " + CATEGORY + " TRACE xtrace message\n"
          + "WARN; " + CATEGORY + "; ?;  " + CATEGORY + " WARN ?\n",
        joinSorted(getMessagesFromDatabase()));

      logger.fatal("m5");

      assertEquals("Logging m5 message should trigger buffer flush for both m4 and m5",
        "DEBUG; " + CATEGORY + "; message with ' quote;  " + CATEGORY + " DEBUG message with ' quote\n"
          + "ERROR; " + CATEGORY + "; m4;  " + CATEGORY + " ERROR m4\n"
          + "FATAL; " + CATEGORY + "; m5;  " + CATEGORY + " FATAL m5\n"
          + "INFO; " + CATEGORY + "; message with \" quote;  " + CATEGORY + " INFO message with \" quote\n"
          + "TRACE; " + CATEGORY + "; xtrace message;  " + CATEGORY + " TRACE xtrace message\n"
          + "WARN; " + CATEGORY + "; ?;  " + CATEGORY + " WARN ?\n",
        joinSorted(getMessagesFromDatabase()));
    } finally {
      Thread.currentThread().setName(oldThreadName);
    }
  }

  /**
   * A logged message must be stored as data, never executed as SQL.
   */
  public void testMessageSqlInjection() throws SQLException {
    PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");

    logger.info(INJECTION);

    assertEquals("the message must be stored verbatim in a single row",
      "INFO; " + CATEGORY + "; " + INJECTION + ";  " + CATEGORY + " INFO " + INJECTION + "\n",
      joinSorted(getMessagesFromDatabase()));
  }

  /**
   * MDC and NDC values must be bound as data too, and the appender must
   * work when configured programmatically without activateOptions().
   */
  public void testMdcAndNdcSqlInjection() throws SQLException {
    JDBCAppender appender = createAppender();
    appender.setSql(
      "insert into logs(level,location,message,message2) values('%p','%X{user}','%m','%x')");
    VectorErrorHandler errorHandler = new VectorErrorHandler();
    appender.setErrorHandler(errorHandler);
    Logger mdcLogger = Logger.getLogger("org.apache.log4j.jdbc.mdc");
    mdcLogger.setAdditivity(false);
    mdcLogger.addAppender(appender);

    // closes the value list right after the MDC value and appends a forged row
    String mdcInjection = "x','y','z'),('F','f','f','f')--";
    String ndcInjection = "n'),('G','g','g','g')--";
    MDC.put("user", mdcInjection);
    NDC.push(ndcInjection);
    mdcLogger.info("hello");

    assertEquals("no error expected", 0, errorHandler.size());
    assertEquals("MDC and NDC values must be stored verbatim in a single row",
      "INFO; " + mdcInjection + "; hello; " + ndcInjection + "\n",
      joinSorted(getMessagesFromDatabase()));
  }

  /**
   * Layouts other than PatternLayout itself cannot be translated into a
   * parameterized statement: they must not be used to build SQL.
   */
  public void testPatternLayoutSubclassIsRejected() throws SQLException {
    String sql =
      "insert into logs(level,location,message,message2) values('%p','%c','%m','%m')";
    JDBCAppender appender = createAppender();
    appender.setLayout(new PatternLayout(sql) {
    });
    VectorErrorHandler errorHandler = new VectorErrorHandler();
    appender.setErrorHandler(errorHandler);
    Logger subclassLogger = Logger.getLogger("org.apache.log4j.jdbc.subclass");
    subclassLogger.setAdditivity(false);
    subclassLogger.addAppender(appender);

    subclassLogger.info(INJECTION);

    assertEquals("nothing may be inserted", "", joinSorted(getMessagesFromDatabase()));
    assertEquals(1, errorHandler.size());
    assertEquals(ErrorCode.MISSING_LAYOUT, errorHandler.getErrorCode(0));
    assertTrue(errorHandler.getException(0) instanceof IllegalArgumentException);
  }

  private JDBCAppender createAppender() {
    JDBCAppender appender = new JDBCAppender();
    appender.setDriver("org.h2.Driver");
    appender.setURL(URL);
    appender.setUser("");
    appender.setPassword("");
    return appender;
  }

  private static String joinSorted(final List list) {
    Collections.sort(list);
    StringBuffer sb = new StringBuffer();
    for (int i = 0; i < list.size(); i++) {
      sb.append((String) list.get(i)).append('\n');
    }
    return sb.toString();
  }

  private List getMessagesFromDatabase() throws SQLException {
    List res = new ArrayList();
    PreparedStatement ps =
      con.prepareStatement("select level,location,message,message2 from logs");
    try {
      ResultSet rs = ps.executeQuery();
      try {
        while (rs.next()) {
          res.add(rs.getString(1) + "; " + rs.getString(2) + "; "
                  + rs.getString(3) + "; " + rs.getString(4));
        }
      } finally {
        rs.close();
      }
    } finally {
      ps.close();
    }
    return res;
  }
}
