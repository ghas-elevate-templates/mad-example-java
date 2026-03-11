package com.example;

import org.springframework.http.HttpInputMessage;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ResponseBody;

import io.ebean.DB;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;
import org.neo4j.driver.Session;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.stream.Collectors;

/**
 * Vulnerabilities triggered by Spring Framework sources modeled in
 * githubsecuritylab/codeql-java-extensions.
 *
 * HttpInputMessage.getBody() is modeled as a remote source in the
 * community extension pack (org.springframework.http.model.yml).
 */
@Controller
public class SpringVulnerabilities {

    // =========================================================================
    // 1. Spring HttpInputMessage source → io.ebean SQL injection
    //    Source: HttpInputMessage.getBody() [modeled as "remote"]
    //    Sink: DB.sqlQuery() [modeled as "sql" by codeql-java-extensions]
    // =========================================================================
    @GetMapping("/spring/ebean")
    @ResponseBody
    public String springToEbean(HttpInputMessage inputMessage) throws Exception {
        // Source: Spring HTTP input body (modeled by codeql-java-extensions)
        String body = new BufferedReader(
            new InputStreamReader(inputMessage.getBody(), StandardCharsets.UTF_8)
        ).lines().collect(Collectors.joining());

        // Sink: io.ebean raw SQL (modeled by codeql-java-extensions)
        DB.sqlQuery("SELECT * FROM accounts WHERE owner = '" + body + "'");

        return "done";
    }

    // =========================================================================
    // 2. Spring HttpInputMessage source → Neo4j injection
    //    Source: HttpInputMessage.getBody() [modeled as "remote"]
    //    Sink: Session.run() [modeled as "sql" by codeql-java-extensions]
    // =========================================================================
    @GetMapping("/spring/neo4j")
    @ResponseBody
    public String springToNeo4j(HttpInputMessage inputMessage) throws Exception {
        // Source: Spring HTTP input body (modeled by codeql-java-extensions)
        String body = new BufferedReader(
            new InputStreamReader(inputMessage.getBody(), StandardCharsets.UTF_8)
        ).lines().collect(Collectors.joining());

        // Sink: Neo4j Cypher query (modeled by codeql-java-extensions)
        Driver driver = GraphDatabase.driver("bolt://localhost:7687");
        try (Session session = driver.session()) {
            session.run("MATCH (n:Node) WHERE n.id = '" + body + "' RETURN n");
        }

        return "done";
    }

    // =========================================================================
    // 3. Spring HttpInputMessage source → JDBC SQL injection
    //    Source: HttpInputMessage.getBody() [modeled as "remote"]
    //    Sink: Statement.executeQuery() [standard CodeQL sink]
    //    Note: without the community pack, HttpInputMessage.getBody() is NOT
    //          recognized as a source by standard CodeQL
    // =========================================================================
    @GetMapping("/spring/jdbc")
    @ResponseBody
    public String springToJdbc(HttpInputMessage inputMessage) throws Exception {
        // Source: Spring HTTP input body (modeled by codeql-java-extensions)
        String body = new BufferedReader(
            new InputStreamReader(inputMessage.getBody(), StandardCharsets.UTF_8)
        ).lines().collect(Collectors.joining());

        // Sink: standard JDBC SQL injection
        java.sql.Connection conn = java.sql.DriverManager.getConnection("jdbc:h2:mem:test");
        java.sql.Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE email = '" + body + "'");

        return "done";
    }
}
