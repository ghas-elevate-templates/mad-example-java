package com.example;

import graphql.schema.DataFetchingEnvironment;

import io.ebean.DB;
import org.neo4j.driver.Driver;
import org.neo4j.driver.GraphDatabase;
import org.neo4j.driver.Session;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

/**
 * Vulnerabilities triggered by GraphQL Java sources modeled in
 * githubsecuritylab/codeql-java-extensions.
 *
 * The DataFetchingEnvironment methods are modeled as remote sources
 * in the community extension pack (graphql.schema.model.yml).
 */
public class GraphQLVulnerabilities {

    // =========================================================================
    // 1. GraphQL source → Neo4j injection
    //    Source: DataFetchingEnvironment.getArgument() [modeled as "remote"]
    //    Sink: Session.run() [modeled as "sql" by codeql-java-extensions]
    // =========================================================================
    public Object searchByGraphQL(DataFetchingEnvironment env) {
        // Source: GraphQL argument (modeled by codeql-java-extensions)
        String username = env.getArgument("username");

        // Sink: Neo4j Cypher query (modeled by codeql-java-extensions)
        Driver driver = GraphDatabase.driver("bolt://localhost:7687");
        try (Session session = driver.session()) {
            return session.run("MATCH (u:User {name: '" + username + "'}) RETURN u");
        }
    }

    // =========================================================================
    // 2. GraphQL source → io.ebean SQL injection
    //    Source: DataFetchingEnvironment.getArguments() [modeled as "remote"]
    //    Sink: DB.sqlQuery() [modeled as "sql" by codeql-java-extensions]
    // =========================================================================
    public Object graphqlToEbean(DataFetchingEnvironment env) {
        // Source: all GraphQL arguments (modeled by codeql-java-extensions)
        String filter = (String) env.getArguments().get("filter");

        // Sink: io.ebean raw SQL (modeled by codeql-java-extensions)
        return DB.sqlQuery("SELECT * FROM products WHERE category = '" + filter + "'");
    }

    // =========================================================================
    // 3. GraphQL source → JDBC SQL injection
    //    Source: DataFetchingEnvironment.getArgument() [modeled as "remote"]
    //    Sink: Statement.executeQuery() [standard CodeQL sink]
    //    Note: This demonstrates that the community pack source enables
    //          detection with standard CodeQL sinks
    // =========================================================================
    public Object graphqlToJdbc(DataFetchingEnvironment env) throws Exception {
        // Source: GraphQL variable (modeled by codeql-java-extensions)
        String orderId = env.getArgument("orderId");

        // Sink: standard JDBC SQL injection
        Connection conn = DriverManager.getConnection("jdbc:h2:mem:test");
        Statement stmt = conn.createStatement();
        return stmt.executeQuery("SELECT * FROM orders WHERE id = '" + orderId + "'");
    }

    // =========================================================================
    // 4. GraphQL source → io.ebean findNative injection
    //    Source: DataFetchingEnvironment.getSource() [modeled as "remote"]
    //    Sink: DB.findNative() [modeled as "sql" by codeql-java-extensions]
    // =========================================================================
    public Object graphqlSourceToEbean(DataFetchingEnvironment env) {
        // Source: GraphQL source object (modeled by codeql-java-extensions)
        String tableName = env.getSource().toString();

        // Sink: io.ebean native query (modeled by codeql-java-extensions)
        return DB.findNative(Object.class, "SELECT * FROM " + tableName);
    }
}
