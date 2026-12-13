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
package org.apache.catalina.valves;

import java.io.CharArrayWriter;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Request;
import org.apache.catalina.valves.AbstractAccessLogValve.AccessLogElement;
import org.apache.tomcat.util.json.JSONParser;

/**
 * Checks that the request line (%r), query string (%q) and request URI (%U)
 * are escaped before being written to the access log.
 */
public class TestAbstractAccessLogValveRequestEscape {

    @Test
    public void testRequestLineEscaped() {
        Request request = createRequest("/a\"b\nc", "q=\"x\"\u0001\u00e9");
        Assert.assertEquals("GET /a\\\"b\\nc?q=\\\"x\\\"\\u0001\\u00e9 HTTP/1.1",
                log(new AccessLogValve(), "%r", request));
    }


    @Test
    public void testQueryEscaped() {
        Request request = createRequest("/", "a=\"1\"\r\n");
        Assert.assertEquals("?a=\\\"1\\\"\\r\\n", log(new AccessLogValve(), "%q", request));
    }


    @Test
    public void testRequestURIEscaped() {
        Request request = createRequest("/p\"\t\u007f\u8765", null);
        Assert.assertEquals("/p\\\"\\t\\u007f\\u8765", log(new AccessLogValve(), "%U", request));
    }


    @Test
    public void testEmptyAndMissingQuery() {
        Request request = createRequest("/", "");
        Assert.assertEquals("?", log(new AccessLogValve(), "%q", request));
        Assert.assertEquals("GET /? HTTP/1.1", log(new AccessLogValve(), "%r", request));

        request = createRequest("/", null);
        Assert.assertEquals("", log(new AccessLogValve(), "%q", request));
        Assert.assertEquals("GET / HTTP/1.1", log(new AccessLogValve(), "%r", request));
    }


    @Test
    public void testJsonInjection() throws Exception {
        String injection = "\",\"evil\":\"1\n";
        Request request = createRequest("/x" + injection, "y=" + injection);
        String result = log(new JsonAccessLogValve(), "%r %q %U", request);

        Assert.assertFalse(result, result.indexOf('\n') > -1);
        Map<String,Object> json = new JSONParser(result).parseObject();
        Set<String> expectedKeys = new HashSet<>(Arrays.asList("request", "query", "path"));
        Assert.assertEquals(result, expectedKeys, json.keySet());
    }


    private static Request createRequest(String uri, String query) {
        org.apache.coyote.Request coyoteRequest = new org.apache.coyote.Request();
        coyoteRequest.setMethod("GET");
        coyoteRequest.requestURI().setString(uri);
        coyoteRequest.queryString().setString(query);
        coyoteRequest.protocol().setString("HTTP/1.1");
        Request request = new Request(null);
        request.setCoyoteRequest(coyoteRequest);
        return request;
    }


    private static String log(AbstractAccessLogValve valve, String pattern, Request request) {
        valve.setPattern(pattern);
        CharArrayWriter buf = new CharArrayWriter();
        for (AccessLogElement element : valve.logElements) {
            element.addElement(buf, request, null, 0);
        }
        return buf.toString();
    }
}
