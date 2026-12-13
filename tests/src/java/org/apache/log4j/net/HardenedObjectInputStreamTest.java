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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.Set;

import junit.framework.TestCase;

import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.spi.LoggingEvent;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            hois.readObject();
            fail("Deeply nested HashSet should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            // Our resolveObject-based collection count limit caught it (pre-JDK 9)
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } catch (java.io.InvalidClassException e) {
            // On JDK 9+, the built-in ObjectInputFilter may reject it first
            // with "filter status: REJECTED". Either way, the attack is blocked.
        } finally {
            hois.close();
        }
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }

    /**
     * CVE-2023-26464 with Hashtable: two Hashtables used as keys of an outer
     * Hashtable, whose values form a DAG of nested Hashtables. Hashtable
     * hashCode() recurses into the values, so reconstituting the outer table
     * costs O(2^N). It must be rejected by the collection count limit.
     */
    public void testDeeplyNestedHashtableRejected() throws Exception {
        Hashtable root = new Hashtable();
        Hashtable h1 = new Hashtable();
        Hashtable h2 = new Hashtable();
        h1.put("foo", "bar");
        root.put(h1, "a");
        root.put(h2, "b");
        for (int i = 0; i < 100; i++) {
            Hashtable t1 = new Hashtable();
            Hashtable t2 = new Hashtable();
            t1.put("foo", "bar");
            h1.put("a", t1);
            h1.put("b", t2);
            h2.put("a", t1);
            h2.put("b", t2);
            h1 = t1;
            h2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, new String[0]);

        try {
            hois.readAdaptedObject();
            fail("Deeply nested Hashtable should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } catch (java.io.InvalidClassException e) {
            // A JVM-wide serialization filter may reject it first.
        } finally {
            hois.close();
        }
    }

    /**
     * CVE-2023-26464 through SocketNode and the Chainsaw LoggingReceiver:
     * a remote LoggingEvent carrying the nested HashSet payload in its MDC
     * properties must be rejected by HardenedLoggingEventInputStream.
     */
    public void testLoggingEventWithNestedHashSetRejected() throws Exception {
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        Hashtable properties = new Hashtable();
        properties.put("payload", root);
        byte[] serialized = serialize(newEvent(properties));

        HardenedLoggingEventInputStream hleis =
            new HardenedLoggingEventInputStream(new ByteArrayInputStream(serialized));
        try {
            hleis.readAdaptedObject();
            fail("LoggingEvent with nested HashSet payload should be rejected");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } catch (java.io.InvalidClassException e) {
            // A JVM-wide serialization filter may reject it first.
        } finally {
            hleis.close();
        }
    }

    /**
     * SocketNode and LoggingReceiver read many events from one stream.
     * readAdaptedObject() must give each event its own collection budget so
     * that a long-lived connection keeps accepting ordinary events.
     */
    public void testReadAdaptedObjectResetsBudgetPerEvent() throws Exception {
        int eventCount = HardenedObjectInputStream.MAX_COLLECTION_COUNT * 2;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < eventCount; i++) {
            Hashtable properties = new Hashtable();
            properties.put("index", String.valueOf(i));
            oos.writeObject(newEvent(properties));
        }
        oos.close();

        HardenedLoggingEventInputStream hleis =
            new HardenedLoggingEventInputStream(new ByteArrayInputStream(bos.toByteArray()));
        for (int i = 0; i < eventCount; i++) {
            LoggingEvent event = (LoggingEvent) hleis.readAdaptedObject();
            assertEquals(String.valueOf(i), event.getMDC("index"));
        }
        hleis.close();
    }

    private static LoggingEvent newEvent(Hashtable properties) {
        return new LoggingEvent(Logger.class.getName(),
                Logger.getLogger(HardenedObjectInputStreamTest.class),
                System.currentTimeMillis(), Level.INFO, "message", "main",
                null, null, null, properties);
    }
}
