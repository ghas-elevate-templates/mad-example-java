package com.example;

import play.mvc.Controller;
import play.mvc.Http;
import play.mvc.Result;

import io.ebean.DB;
import org.neo4j.driver.Driver;
import org.neo4j.driver.Session;
import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.JSch;

/**
 * Vulnerabilities triggered by Play Framework sources modeled in
 * githubsecuritylab/codeql-java-extensions.
 *
 * The Play Framework Http.Request and Http$RequestHeader methods are modeled
 * as remote sources in the community extension pack (play.mvc.model.yml).
 * Sinks like io.ebean, Neo4j, and JSch are also modeled by the same pack.
 */
public class PlayVulnerabilities extends Controller {

    // =========================================================================
    // 1. Play Framework source → io.ebean SQL injection sink
    //    Source: Http.Request.body().asText() [modeled as "remote" source]
    //    Sink: DB.sqlQuery() [modeled as "sql" sink]
    // =========================================================================
    public Result ebeanSqlInjection(Http.Request request) {
        // Source: request body (modeled by codeql-java-extensions)
        String userInput = request.body().asText();

        // Sink: io.ebean raw SQL query (modeled by codeql-java-extensions)
        DB.sqlQuery("SELECT * FROM users WHERE name = '" + userInput + "'");

        return ok("query executed");
    }

    // =========================================================================
    // 2. Play Framework source → Neo4j Cypher injection sink
    //    Source: Http$RequestHeader.getQueryString() [modeled as "remote" source]
    //    Sink: QueryRunner.run() [modeled as "sql" sink]
    // =========================================================================
    public Result neo4jInjection(Http.Request request) {
        // Source: query string parameter (modeled by codeql-java-extensions)
        String searchTerm = request.getQueryString("search");

        // Sink: Neo4j Cypher query (modeled by codeql-java-extensions)
        Driver driver = org.neo4j.driver.GraphDatabase.driver("bolt://localhost:7687");
        try (Session session = driver.session()) {
            session.run("MATCH (n) WHERE n.name = '" + searchTerm + "' RETURN n");
        }

        return ok("neo4j query executed");
    }

    // =========================================================================
    // 3. Play Framework source → JSch command injection sink
    //    Source: Http$RequestHeader.header() [modeled as "remote" source]
    //    Sink: ChannelExec.setCommand() [modeled as "command-injection" sink]
    // =========================================================================
    public Result commandInjection(Http.Request request) {
        // Source: HTTP header value (modeled by codeql-java-extensions)
        String hostname = request.header("X-Target-Host").orElse("localhost");

        try {
            // Sink: JSch command execution (modeled by codeql-java-extensions)
            JSch jsch = new JSch();
            com.jcraft.jsch.Session sshSession = jsch.getSession("admin", "server", 22);
            sshSession.connect();
            ChannelExec channel = (ChannelExec) sshSession.openChannel("exec");
            channel.setCommand("ping -c 1 " + hostname);
            channel.connect();
        } catch (Exception e) {
            // ignore
        }

        return ok("command executed");
    }

    // =========================================================================
    // 4. Play Framework source → io.ebean orderBy SQL injection
    //    Source: Http.Request cookies (modeled by codeql-java-extensions)
    //    Sink: Query.orderBy() [modeled as "sql" sink]
    // =========================================================================
    public Result ebeanOrderByInjection(Http.Request request) {
        // Source: cookie value (modeled by codeql-java-extensions)
        String sortOrder = request.cookie("sort").map(c -> c.value()).orElse("id");

        // Sink: io.ebean orderBy clause (modeled by codeql-java-extensions)
        DB.find(Object.class).orderBy(sortOrder).findList();

        return ok("query executed");
    }

    // =========================================================================
    // 5. Play Framework source → io.ebean RawSqlBuilder injection
    //    Source: Http$RequestHeader.path() [modeled as "remote" source]
    //    Sink: RawSqlBuilder.parse() [modeled as "sql" sink]
    // =========================================================================
    public Result ebeanRawSqlInjection(Http.Request request) {
        // Source: request path (modeled by codeql-java-extensions)
        String filter = request.path();

        // Sink: io.ebean raw SQL (modeled by codeql-java-extensions)
        io.ebean.RawSqlBuilder.parse("SELECT id, name FROM users WHERE " + filter);

        return ok("raw sql executed");
    }
}
