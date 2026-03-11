package com.example;

import io.undertow.server.HttpHandler;
import io.undertow.server.HttpServerExchange;
import io.undertow.util.HeaderValues;

import io.ebean.DB;
import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.JSch;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

/**
 * Vulnerabilities triggered by Undertow sources modeled in
 * githubsecuritylab/codeql-java-extensions (undertow-core.model.yml).
 *
 * Undertow's HttpServerExchange methods are modeled as remote sources.
 */
public class UndertowVulnerabilities implements HttpHandler {

    // =========================================================================
    // 1. Undertow source → SQL injection
    //    Source: HttpServerExchange query parameters
    //    Sink: JDBC Statement.executeQuery() [standard CodeQL sink]
    // =========================================================================
    @Override
    public void handleRequest(HttpServerExchange exchange) throws Exception {
        // Source: Undertow request parameter
        String username = exchange.getQueryParameters().get("username").getFirst();

        // Sink: SQL injection
        Connection conn = DriverManager.getConnection("jdbc:h2:mem:test");
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + username + "'");

        exchange.getResponseSender().send("ok");
    }

    // =========================================================================
    // 2. Undertow source → io.ebean SQL injection
    //    Source: HttpServerExchange path
    //    Sink: DB.sqlQuery() [modeled as "sql" by codeql-java-extensions]
    // =========================================================================
    public void pathToEbean(HttpServerExchange exchange) {
        // Source: Undertow request path
        String path = exchange.getRequestPath();

        // Sink: io.ebean SQL (modeled by codeql-java-extensions)
        DB.sqlQuery("SELECT * FROM pages WHERE url = '" + path + "'");
    }

    // =========================================================================
    // 3. Undertow source → command injection
    //    Source: HttpServerExchange headers
    //    Sink: ChannelExec.setCommand() [modeled by codeql-java-extensions]
    // =========================================================================
    public void headerToCommand(HttpServerExchange exchange) throws Exception {
        // Source: Undertow request header
        String host = exchange.getRequestHeaders().getFirst("X-Forward-Host");

        // Sink: JSch command injection (modeled by codeql-java-extensions)
        JSch jsch = new JSch();
        com.jcraft.jsch.Session sshSession = jsch.getSession("admin", "bastion", 22);
        sshSession.connect();
        ChannelExec channel = (ChannelExec) sshSession.openChannel("exec");
        channel.setCommand("nslookup " + host);
        channel.connect();
    }
}
