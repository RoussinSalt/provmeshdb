package query.tbql.executor.dbadaptor;

import java.io.FileInputStream;
import java.io.InputStream;
import java.util.HashSet;
import java.util.Properties;
import java.util.Set;

public class Neo4jDBProperties {
	private String host;
	private String database;
	private String user;
	private String password;
	private String fileTable;
	private String processTable;
	private String networkTable;
	private String fileEventTable;
	private String processEventTable;
	private String networkEventTable;
	private String processAttribute;
	private String fileAttribute;
	private String networkAttribute;
	private String eventAttribute;
	private String eventIdAttribute;
	private String eventOperationAttribute;
	private String eventStartTimeAttribute;
	private String eventEndTimeAttribute;
	private String eventOperationValuePrefix;
	private boolean eventOperationValueUppercase;
	private Set<String> reverseFileEventOperations;
	private Set<String> reverseNetworkEventOperations;
	private boolean provMeshDBCprMode;
	private boolean provMeshDBCprFullScan;
	private String provMeshDBHeatLabel;
	private int provMeshDBMaxRangePathLength;
	
	public Neo4jDBProperties() {
		String configPath = System.getProperty("neo4j.db.properties");
		if (configPath == null || configPath.trim().isEmpty()) {
			configPath = System.getenv("NEO4J_DB_PROPERTIES");
		}
		if (configPath == null || configPath.trim().isEmpty()) {
			configPath = "cfg/database/neo4j_db.properties";
		}
		loadProperties(configPath);
	}
	
	public Neo4jDBProperties(String propertyFilePath) {
		loadProperties(propertyFilePath);
	}

	public void loadProperties(String configFile) {
		Properties prop = new Properties();
		try {
			// Load a properties file from config file, inside static method
			try {
				prop.load(new FileInputStream(configFile));
			} catch (Exception e) {
				ClassLoader classLoader = Thread.currentThread().getContextClassLoader();
				InputStream input = classLoader.getResourceAsStream("neo4j_db.properties");
				prop = new Properties();
				prop.load(input);
			}
			
			// Get the property value and print it out
			host = prop.getProperty("host");
			database = prop.getProperty("database");
			user = prop.getProperty("user");
			password = prop.getProperty("password");
			fileTable = prop.getProperty("fileTable");
			processTable = prop.getProperty("processTable");
			networkTable = prop.getProperty("networkTable");
			fileEventTable = prop.getProperty("fileEventTable");
			processEventTable = prop.getProperty("processEventTable");
			networkEventTable = prop.getProperty("networkEventTable");
			processAttribute = prop.getProperty("processAttribute", "exename");
			fileAttribute = prop.getProperty("fileAttribute", "name");
			networkAttribute = prop.getProperty("networkAttribute", "dstip");
			eventAttribute = prop.getProperty("eventAttribute", "hostname");
			eventIdAttribute = prop.getProperty("eventIdAttribute", "id");
			eventOperationAttribute = prop.getProperty("eventOperationAttribute", "optype");
			eventStartTimeAttribute = prop.getProperty("eventStartTimeAttribute", "starttime");
			eventEndTimeAttribute = prop.getProperty("eventEndTimeAttribute", "endtime");
			eventOperationValuePrefix = prop.getProperty("eventOperationValuePrefix", "");
			eventOperationValueUppercase = Boolean.parseBoolean(prop.getProperty("eventOperationValueUppercase", "false"));
			reverseFileEventOperations = parseOperationSet(prop.getProperty("reverseFileEventOperations", ""));
			reverseNetworkEventOperations = parseOperationSet(prop.getProperty("reverseNetworkEventOperations", ""));
			String queryMode = prop.getProperty("queryMode", "");
			String normalizedQueryMode = queryMode.trim().toLowerCase();
			provMeshDBCprMode = Boolean.parseBoolean(prop.getProperty("provMeshDBCprMode", "false"))
					|| normalizedQueryMode.equals("provmeshdb_cpr")
					|| normalizedQueryMode.equals("provmeshdb_cpr_full");
			String cprTraversal = prop.getProperty("provMeshDBCprTraversal", "").trim();
			provMeshDBCprFullScan = normalizedQueryMode.equals("provmeshdb_cpr_full")
					|| cprTraversal.equalsIgnoreCase("full")
					|| cprTraversal.equalsIgnoreCase("full_scan");
			provMeshDBHeatLabel = prop.getProperty("provMeshDBHeatLabel", "RiskHeatmapNode");
			provMeshDBMaxRangePathLength = Integer.parseInt(prop.getProperty("provMeshDBMaxRangePathLength", "5"));
			if (provMeshDBMaxRangePathLength < 1) {
				provMeshDBMaxRangePathLength = 5;
			}
		} catch (Exception ex) {
			ex.printStackTrace();
		}
	}

	private Set<String> parseOperationSet(String operations) {
		Set<String> result = new HashSet<>();
		if (operations == null || operations.trim().isEmpty()) {
			return result;
		}
		for (String operation : operations.split(",")) {
			String normalized = operation.trim();
			if (!normalized.isEmpty()) {
				result.add(normalized);
			}
		}
		return result;
	}

	public String getHost() {
		return host;
	}

	public void setHost(String host) {
		this.host = host;
	}

	public String getDatabase() {
		return database;
	}

	public void setDatabase(String database) {
		this.database = database;
	}

	public String getUser() {
		return user;
	}

	public void setUser(String user) {
		this.user = user;
	}

	public String getPassword() {
		return password;
	}

	public void setPassword(String password) {
		this.password = password;
	}

	public String getFileTable() {
		return fileTable;
	}

	public void setFileTable(String fileTable) {
		this.fileTable = fileTable;
	}

	public String getProcessTable() {
		return processTable;
	}

	public void setProcessTable(String processTable) {
		this.processTable = processTable;
	}

	public String getNetworkTable() {
		return networkTable;
	}

	public void setNetworkTable(String networkTable) {
		this.networkTable = networkTable;
	}

	public String getFileEventTable() {
		return fileEventTable;
	}

	public void setFileEventTable(String fileEventTable) {
		this.fileEventTable = fileEventTable;
	}

	public String getProcessEventTable() {
		return processEventTable;
	}

	public void setProcessEventTable(String processEventTable) {
		this.processEventTable = processEventTable;
	}

	public String getNetworkEventTable() {
		return networkEventTable;
	}

	public void setNetworkEventTable(String networkEventTable) {
		this.networkEventTable = networkEventTable;
	}

	public String mapAttribute(String type, String attributeName) {
		if (type == null || attributeName == null) {
			return attributeName;
		}
		switch (type) {
		case "processlet":
			if (attributeName.equals("id")) {
				return "index_id";
			}
			if (attributeName.equals("exename")) {
				return processAttribute;
			}
			break;
		case "file":
			if (attributeName.equals("id")) {
				return "index_id";
			}
			if (attributeName.equals("name")) {
				return fileAttribute;
			}
			break;
		case "ipchannel":
			if (attributeName.equals("id")) {
				return "index_id";
			}
			if (attributeName.equals("dstip")) {
				return networkAttribute;
			}
			if (attributeName.equals("srcip")) {
				return "src_addr";
			}
			if (attributeName.equals("dstport")) {
				return "dst_port";
			}
			if (attributeName.equals("srcport")) {
				return "src_port";
			}
			break;
		case "fileevent":
		case "processletevent":
		case "ipchannelevent":
			if (attributeName.equals("id")) {
				return eventIdAttribute;
			}
			if (attributeName.equals("hostname")) {
				return eventAttribute;
			}
			if (attributeName.equals("optype")) {
				return eventOperationAttribute;
			}
			if (attributeName.equals("starttime")) {
				return eventStartTimeAttribute;
			}
			if (attributeName.equals("endtime")) {
				return eventEndTimeAttribute;
			}
			if (attributeName.equals("srcid")) {
				return "src_index_id";
			}
			if (attributeName.equals("dstid")) {
				return "dst_index_id";
			}
			break;
		default:
			break;
		}
		return attributeName;
	}

	public String mapOperationValue(String operationValue) {
		String mapped = eventOperationValuePrefix + operationValue;
		if (eventOperationValueUppercase) {
			mapped = mapped.toUpperCase();
		}
		return mapped;
	}

	public boolean isReverseOperation(String eventType, String mappedOperationValue) {
		if (eventType == null || mappedOperationValue == null) {
			return false;
		}
		switch (eventType) {
		case "fileevent":
			return reverseFileEventOperations.contains(mappedOperationValue);
		case "ipchannelevent":
			return reverseNetworkEventOperations.contains(mappedOperationValue);
		default:
			return false;
		}
	}

	public boolean isProvMeshDBCprMode() {
		return provMeshDBCprMode;
	}

	public boolean isProvMeshDBCprFullScan() {
		return provMeshDBCprFullScan;
	}

	public String getProvMeshDBHeatLabel() {
		return provMeshDBHeatLabel;
	}

	public int getProvMeshDBMaxRangePathLength() {
		return provMeshDBMaxRangePathLength;
	}
}
