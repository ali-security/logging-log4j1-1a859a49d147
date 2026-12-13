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

package org.apache.log4j.net;

import junit.framework.TestCase;
import org.apache.log4j.Appender;
import org.apache.log4j.Logger;
import org.apache.log4j.spi.ErrorHandler;
import org.apache.log4j.spi.LoggingEvent;

import javax.jms.Topic;
import javax.jms.TopicConnectionFactory;
import javax.naming.Context;
import javax.naming.NamingException;
import javax.naming.spi.InitialContextFactory;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Hashtable;
import java.util.Vector;

/**
 * Tests for CVE-2021-4104: an attacker able to edit the log4j configuration
 * must not be able to make JMSAppender perform JNDI requests outside of the
 * java: namespace through its TopicConnectionFactoryBindingName or
 * TopicBindingName options.
 */
public class JMSAppenderTest extends TestCase {

    /** JNDI name pointing to a remote LDAP server, as used by the exploit. */
    private static final String LDAP_NAME = "ldap://127.0.0.1:1/Exploit";

    private static final String TCF_NAME = "java:comp/env/jms/TopicConnectionFactory";

    private static final String TOPIC_NAME = "java:comp/env/jms/Topic";

    /** Names which reached the stub JNDI provider. */
    static final Vector lookedUpNames = new Vector();

    private JMSAppender appender;

    private RecordingErrorHandler errorHandler;

    /**
     *  Create new instance.
     */
    public JMSAppenderTest(final String testName) {
        super(testName);
    }

    protected void setUp() {
        lookedUpNames.removeAllElements();
        errorHandler = new RecordingErrorHandler();
        appender = new JMSAppender();
        appender.setName("jms");
        appender.setErrorHandler(errorHandler);
    }

    protected void tearDown() {
        appender.close();
        lookedUpNames.removeAllElements();
    }

    /**
     * A TopicConnectionFactoryBindingName pointing to a remote LDAP server
     * must be refused before any JNDI request is made.
     */
    public void testLdapTopicConnectionFactoryBindingNameIsRejected() {
        appender.setTopicConnectionFactoryBindingName(LDAP_NAME);
        appender.setTopicBindingName(TOPIC_NAME);
        appender.activateOptions();

        assertRejected(LDAP_NAME);
        assertNull(appender.getTopicConnection());
    }

    /**
     * A TopicBindingName pointing to a remote LDAP server must be refused,
     * even once the topic connection factory has been resolved.
     */
    public void testLdapTopicBindingNameIsRejected() {
        useStubProvider();
        appender.setTopicConnectionFactoryBindingName(TCF_NAME);
        appender.setTopicBindingName(LDAP_NAME);
        appender.activateOptions();

        assertRejected(LDAP_NAME);
        assertEquals(1, lookedUpNames.size());
        assertEquals(TCF_NAME, lookedUpNames.elementAt(0));
    }

    /**
     * Names outside of the java: namespace are resolved by the configured
     * JNDI provider (which an attacker may point to his own LDAP or RMI
     * server) and must never reach it.
     */
    public void testNameOutsideJavaNamespaceNeverReachesProvider() {
        useStubProvider();
        appender.setTopicConnectionFactoryBindingName("cn=Exploit");
        appender.setTopicBindingName("rmi://127.0.0.1:1/Exploit");
        appender.activateOptions();

        assertRejected("cn=Exploit");
        assertEquals(0, lookedUpNames.size());
    }

    /**
     * lookup() refuses every name which does not start with java:.
     */
    public void testLookupRejectsNamesOutsideJavaNamespace() throws NamingException {
        Context ctx = new StubContextFactory().getInitialContext(new Hashtable());
        String[] names = new String[] {
            LDAP_NAME,
            "ldaps://127.0.0.1:1/Exploit",
            "rmi://127.0.0.1:1/Exploit",
            "iiop://127.0.0.1:1/Exploit",
            "corbaname:iiop:127.0.0.1:1#Exploit",
            "dns://127.0.0.1:1/Exploit",
            "nis://127.0.0.1:1/Exploit",
            "jms/Topic",
            " java:comp/env/jms/Topic",
            "JAVA:comp/env/jms/Topic"
        };
        for (int i = 0; i < names.length; i++) {
            try {
                appender.lookup(ctx, names[i]);
                fail("lookup of [" + names[i] + "] should have been refused");
            } catch (NamingException e) {
                assertEquals(JNDIUtil.RESTRICTION_MSG + names[i], e.getMessage());
            }
        }
        assertEquals(0, lookedUpNames.size());
    }

    /**
     * Names in the java: namespace are still looked up and the appender
     * becomes operational.
     */
    public void testJavaNamespaceBindingNamesAreLookedUp() {
        useStubProvider();
        appender.setTopicConnectionFactoryBindingName(TCF_NAME);
        appender.setTopicBindingName(TOPIC_NAME);
        appender.activateOptions();

        assertEquals(0, errorHandler.exceptions.size());
        assertEquals(2, lookedUpNames.size());
        assertEquals(TCF_NAME, lookedUpNames.elementAt(0));
        assertEquals(TOPIC_NAME, lookedUpNames.elementAt(1));
        assertNotNull(appender.getTopicConnection());
        assertNotNull(appender.getTopicSession());
        assertNotNull(appender.getTopicPublisher());
    }

    private void useStubProvider() {
        appender.setInitialContextFactoryName(StubContextFactory.class.getName());
        appender.setProviderURL("ldap://127.0.0.1:1/");
    }

    private void assertRejected(final String name) {
        assertEquals(1, errorHandler.exceptions.size());
        Exception e = (Exception) errorHandler.exceptions.elementAt(0);
        assertTrue("unexpected exception " + e, e instanceof NamingException);
        assertEquals(JNDIUtil.RESTRICTION_MSG + name, e.getMessage());
        assertNull(appender.getTopicPublisher());
    }

    /**
     * JNDI provider selected through the InitialContextFactoryName option.
     * Names reaching it are recorded and resolved to JMS stubs.
     */
    public static class StubContextFactory implements InitialContextFactory {
        public Context getInitialContext(final Hashtable environment) {
            return (Context) stub(new Class[] { Context.class });
        }
    }

    static Object stub(final Class[] interfaces) {
        return Proxy.newProxyInstance(JMSAppenderTest.class.getClassLoader(),
            interfaces, new StubHandler());
    }

    private static class StubHandler implements InvocationHandler {
        public Object invoke(final Object proxy, final Method method, final Object[] args) {
            String methodName = method.getName();
            if (method.getDeclaringClass() == Object.class) {
                if ("equals".equals(methodName)) {
                    return proxy == args[0] ? Boolean.TRUE : Boolean.FALSE;
                }
                if ("hashCode".equals(methodName)) {
                    return new Integer(System.identityHashCode(proxy));
                }
                return "stub";
            }
            if (method.getDeclaringClass() == Context.class && "lookup".equals(methodName)) {
                lookedUpNames.addElement(String.valueOf(args[0]));
                return stub(new Class[] { TopicConnectionFactory.class, Topic.class });
            }
            Class returnType = method.getReturnType();
            if (returnType.isInterface()) {
                return stub(new Class[] { returnType });
            }
            if (returnType == Boolean.TYPE) {
                return Boolean.FALSE;
            }
            if (returnType == Integer.TYPE) {
                return new Integer(0);
            }
            return null;
        }
    }

    private static class RecordingErrorHandler implements ErrorHandler {
        final Vector exceptions = new Vector();

        public void setLogger(final Logger logger) {
        }

        public void error(final String message, final Exception e, final int errorCode) {
            exceptions.addElement(e);
        }

        public void error(final String message) {
        }

        public void error(final String message, final Exception e, final int errorCode,
                          final LoggingEvent event) {
            exceptions.addElement(e);
        }

        public void setAppender(final Appender appender) {
        }

        public void setBackupAppender(final Appender appender) {
        }

        public void activateOptions() {
        }
    }
}
