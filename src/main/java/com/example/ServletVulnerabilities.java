package com.example;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import io.ebean.DB;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;
import org.neo4j.driver.Session;
import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.JSch;

import java.io.IOException;
import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

/**
 * Vulnerabilities triggered by additional javax.servlet sources modeled in
 * githubsecuritylab/codeql-java-extensions.
 *
 * The extensions pack adds "uri-path" typed sources for HttpServletRequest
 * methods like getPathInfo(), getPathTranslated(), getRequestURI(), etc.
 * (javax.servlet.http.model.yml)
 *
 * While standard CodeQL models some servlet methods, the community pack
 * adds more specific source types that enable additional query results.
 */
public class ServletVulnerabilities {

    // =========================================================================
    // 1. Servlet path source → io.ebean SQL injection
    //    Source: HttpServletRequest.getPathInfo() [modeled as "uri-path"]
    //    Sink: DB.sqlQuery() [modeled as "sql" by codeql-java-extensions]
    // =========================================================================
    public void pathToEbean(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        // Source: request path info (community pack adds uri-path source model)
        String pathInfo = request.getPathInfo();

        // Sink: io.ebean SQL query (modeled by codeql-java-extensions)
        DB.sqlQuery("SELECT * FROM resources WHERE path = '" + pathInfo + "'");

        response.getWriter().write("ok");
    }

    // =========================================================================
    // 2. Servlet URI source → Neo4j injection
    //    Source: HttpServletRequest.getRequestURI() [modeled as "uri-path"]
    //    Sink: Session.run() [modeled as "sql" by codeql-java-extensions]
    // =========================================================================
    public void uriToNeo4j(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        // Source: request URI (community pack adds uri-path source model)
        String uri = request.getRequestURI();

        // Sink: Neo4j injection (modeled by codeql-java-extensions)
        Driver driver = GraphDatabase.driver("bolt://localhost:7687");
        try (Session session = driver.session()) {
            session.run("MATCH (r:Resource {path: '" + uri + "'}) RETURN r");
        }

        response.getWriter().write("ok");
    }

    // =========================================================================
    // 3. Servlet path source → JSch command injection
    //    Source: HttpServletRequest.getServletPath() [modeled as "uri-path"]
    //    Sink: ChannelExec.setCommand() [modeled as "command-injection"]
    // =========================================================================
    public void pathToCommand(HttpServletRequest request, HttpServletResponse response)
            throws Exception {
        // Source: servlet path (community pack adds uri-path source model)
        String servletPath = request.getServletPath();

        // Sink: JSch command injection (modeled by codeql-java-extensions)
        JSch jsch = new JSch();
        com.jcraft.jsch.Session sshSession = jsch.getSession("user", "server", 22);
        sshSession.connect();
        ChannelExec channel = (ChannelExec) sshSession.openChannel("exec");
        channel.setCommand("cat " + servletPath);
        channel.connect();

        response.getWriter().write("ok");
    }

    // =========================================================================
    // 4. Servlet path source → JDBC SQL injection
    //    Source: HttpServletRequest.getPathTranslated() [modeled as "uri-path"]
    //    Sink: Statement.executeQuery() [standard CodeQL sink]
    // =========================================================================
    public void translatedPathToJdbc(HttpServletRequest request, HttpServletResponse response)
            throws Exception {
        // Source: translated path (community pack adds uri-path source model)
        String translatedPath = request.getPathTranslated();

        // Sink: standard JDBC
        Connection conn = DriverManager.getConnection("jdbc:h2:mem:test");
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM files WHERE path = '" + translatedPath + "'");

        response.getWriter().write("ok");
    }

    // =========================================================================
    // 5. Servlet URL source → io.ebean findNative injection
    //    Source: HttpServletRequest.getRequestURL() [modeled as "uri-path"]
    //    Sink: DB.findNative() [modeled as "sql" by codeql-java-extensions]
    // =========================================================================
    public void urlToEbean(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        // Source: request URL (community pack adds uri-path source model)
        String requestUrl = request.getRequestURL().toString();

        // Sink: io.ebean native SQL (modeled by codeql-java-extensions)
        DB.findNative(Object.class, "SELECT * FROM audit_log WHERE url = '" + requestUrl + "'");

        response.getWriter().write("ok");
    }
}
