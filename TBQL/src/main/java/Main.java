import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import query.tbql.executor.TBQLQueryExecutor;
import query.tbql.executor.dbadaptor.Neo4jDBProperties;
import query.tbql.executor.dbadaptor.PostgresDBProperties;
import query.tbql.executor.handler.ConsoleErrorHandler;
import query.tbql.executor.handler.ConsoleResultHandler;

public class Main {
    private static void runTBQL(Path queryPath) throws Exception {
        String query = Files.readString(queryPath, StandardCharsets.UTF_8);
        System.out.println(query);
        System.out.println("=====================================TBQL Execution=====================================");

        long startTime = System.currentTimeMillis();

        PostgresDBProperties postgresDbProperty = new PostgresDBProperties();
        Neo4jDBProperties neo4jDbProperty = new Neo4jDBProperties();

        TBQLQueryExecutor tbqlQueryExecutor = new TBQLQueryExecutor();
        tbqlQueryExecutor.setResultHandler(new ConsoleResultHandler());
        tbqlQueryExecutor.setErrorHandler(new ConsoleErrorHandler());
        tbqlQueryExecutor.setPostgresDbProperty(postgresDbProperty);
        tbqlQueryExecutor.setNeo4jDbProperty(neo4jDbProperty);

        long parseStartTime = System.currentTimeMillis();
        tbqlQueryExecutor.parseExpression(query);
        long parseEndTime = System.currentTimeMillis();
        if (debugTimingsEnabled()) {
            System.err.println("[tbql-timing] parseExpression: "
                    + (parseEndTime - parseStartTime) / 1000.0 + "s");
        }

        long runStartTime = System.currentTimeMillis();
        tbqlQueryExecutor.run();
        long runEndTime = System.currentTimeMillis();
        if (debugTimingsEnabled()) {
            System.err.println("[tbql-timing] executor.run: "
                    + (runEndTime - runStartTime) / 1000.0 + "s");
        }

        long endTime = System.currentTimeMillis();
        String elapsedTime = (endTime - startTime) / 1000.0 + "s";
        System.out.println("Query execution time (total): " + elapsedTime);
    }

    private static boolean debugTimingsEnabled() {
        return Boolean.parseBoolean(System.getProperty("tbql.debug.timings", "false"));
    }

    private static void printUsage() {
        System.out.println("Usage: mvn exec:java -Dexec.args=\"/path/to/query.tbql\"");
        System.out.println("Run from the TBQL directory with database properties under cfg/database/.");
        System.out.println("Set NEO4J_DB_PROPERTIES or -Dneo4j.db.properties to select a Neo4j configuration.");
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && ("--help".equals(args[0]) || "-h".equals(args[0]))) {
            printUsage();
            return;
        }
        if (args.length != 1) {
            printUsage();
            throw new IllegalArgumentException("Provide exactly one TBQL query file.");
        }

        Path queryPath = Path.of(args[0]);
        if (!Files.isRegularFile(queryPath) || !Files.isReadable(queryPath)) {
            throw new IllegalArgumentException("Cannot read TBQL query file: " + queryPath);
        }
        runTBQL(queryPath);
    }
}
