package com.example;

import javax.servlet.http.HttpServletRequest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.io.Files;
import org.apache.commons.io.IOUtils;
import org.apache.commons.lang3.StringUtils;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.io.FileWriter;

/**
 * Exercises taint propagation through external library APIs.
 *
 * These patterns produce results from the library-sources pack
 * (githubsecuritylab/codeql-java-library-sources) because that pack models
 * taint flow summaries through many popular library methods, enabling
 * CodeQL to track data through previously un-modeled library calls.
 *
 * The library-sources pack also includes the ExternalAPIsUsedWithUntrustedData
 * query which reports external API calls that receive untrusted data.
 */
public class ExternalLibUsage {

    // =========================================================================
    // 1. Taint through Apache Commons IO (modeled by library-sources)
    //    The IOUtils.toString() summary allows taint to flow through it
    // =========================================================================
    public void commonsIoTaintFlow(HttpServletRequest request) throws Exception {
        // Standard servlet source
        InputStream inputStream = request.getInputStream();

        // Taint propagation via Apache Commons IO (modeled by library-sources)
        String data = IOUtils.toString(inputStream, StandardCharsets.UTF_8);

        // Sink: SQL injection
        Connection conn = DriverManager.getConnection("jdbc:h2:mem:test");
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM data WHERE value = '" + data + "'");
    }

    // =========================================================================
    // 2. Taint through Apache Commons Lang (modeled by library-sources)
    //    StringUtils methods preserve taint
    // =========================================================================
    public void commonsLangTaintFlow(HttpServletRequest request) throws Exception {
        String userInput = request.getParameter("input");

        // Taint propagation via Apache Commons Lang (modeled by library-sources)
        String trimmed = StringUtils.trim(userInput);
        String normalized = StringUtils.normalizeSpace(trimmed);

        // Sink: file write
        FileWriter fw = new FileWriter("/tmp/" + normalized);
        fw.write("data");
        fw.close();
    }

    // =========================================================================
    // 3. Taint through Jackson ObjectMapper (modeled by library-sources)
    //    ObjectMapper.readTree() and JsonNode methods preserve taint
    // =========================================================================
    public void jacksonTaintFlow(HttpServletRequest request) throws Exception {
        String jsonBody = request.getParameter("json");

        // Taint propagation via Jackson (modeled by library-sources)
        ObjectMapper mapper = new ObjectMapper();
        JsonNode node = mapper.readTree(jsonBody);
        String value = node.get("query").asText();

        // Sink: SQL injection
        Connection conn = DriverManager.getConnection("jdbc:h2:mem:test");
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM results WHERE q = '" + value + "'");
    }

    // =========================================================================
    // 4. Taint through Guava IO (modeled by library-sources)
    //    Guava's file/string utilities preserve taint
    // =========================================================================
    public void guavaTaintFlow(HttpServletRequest request) throws Exception {
        String filename = request.getParameter("file");

        // Taint propagation via Guava (modeled by library-sources)
        String content = Files.asCharSource(new File(filename), StandardCharsets.UTF_8).read();

        // Sink: command injection
        Runtime.getRuntime().exec("process " + content);
    }

    // =========================================================================
    // 5. Taint through OkHttp (modeled by library-sources)
    //    OkHttp response handling preserves taint
    // =========================================================================
    public void okHttpTaintFlow(HttpServletRequest request) throws Exception {
        String targetUrl = request.getParameter("url");

        // Taint propagation via OkHttp (modeled by library-sources)
        OkHttpClient client = new OkHttpClient();
        Request okhttpRequest = new Request.Builder().url(targetUrl).build();
        Response okhttpResponse = client.newCall(okhttpRequest).execute();
        String responseBody = okhttpResponse.body().string();

        // Sink: SQL injection with SSRF-obtained data
        Connection conn = DriverManager.getConnection("jdbc:h2:mem:test");
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM cache WHERE data = '" + responseBody + "'");
    }

    // =========================================================================
    // 6. Multiple library APIs in chain (for library-sources reporting)
    //    Demonstrates untrusted data flowing through multiple external APIs
    // =========================================================================
    public void multiLibChain(HttpServletRequest request) throws Exception {
        // Standard source
        String userInput = request.getParameter("data");

        // Flow through multiple libraries (each call reported by library-sources)
        String step1 = StringUtils.stripToEmpty(userInput);
        String step2 = org.apache.commons.lang3.StringEscapeUtils.escapeHtml4(step1);
        byte[] step3 = step2.getBytes(StandardCharsets.UTF_8);
        String step4 = org.apache.commons.codec.binary.Base64.encodeBase64String(step3);

        // Sink: command injection
        Runtime.getRuntime().exec(new String[]{"echo", step4});
    }
}
