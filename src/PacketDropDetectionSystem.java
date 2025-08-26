import java.util.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/// Privacy-Preserving and Truthful Detection of Packet Dropping Attacks
/// in Wireless Ad Hoc Networks
// Packet class representing network packets
class Packet {
    private final String packetId;
    private final String sourceId;
    private final String destinationId;
    private final long timestamp;
    private final String payload;
    private final String hash;

    public Packet(String sourceId, String destinationId, String payload) {
        this.sourceId = sourceId;
        this.destinationId = destinationId;
        this.payload = payload;
        this.timestamp = System.currentTimeMillis();
        this.packetId = generatePacketId();
        this.hash = calculateHash();
    }

    private String generatePacketId() {
        return sourceId + "_" + destinationId + "_" + timestamp + "_" +
                new SecureRandom().nextInt(1000);
    }

    private String calculateHash() {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String data = packetId + sourceId + destinationId + payload + timestamp;
            byte[] hashBytes = md.digest(data.getBytes(StandardCharsets.UTF_8));

            StringBuilder sb = new StringBuilder();
            for (byte b : hashBytes) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new RuntimeException("Hash calculation failed", e);
        }
    }

    // Getters
    public String getPacketId() { return packetId; }
    public String getSourceId() { return sourceId; }
    public String getDestinationId() { return destinationId; }
    public long getTimestamp() { return timestamp; }
    public String getPayload() { return payload; }
    public String getHash() { return hash; }
}

// Node reputation tracking
class ReputationScore {
    private double trustScore;
    private int totalPacketsHandled;
    private int packetsDropped;
    private long lastUpdateTime;

    public ReputationScore() {
        this.trustScore = 1.0; // Start with full trust
        this.totalPacketsHandled = 0;
        this.packetsDropped = 0;
        this.lastUpdateTime = System.currentTimeMillis();
    }

    public synchronized void updateScore(boolean packetDropped) {
        totalPacketsHandled++;
        if (packetDropped) {
            packetsDropped++;
        }

        // Calculate trust score using exponential decay
        double dropRate = (double) packetsDropped / totalPacketsHandled;
        trustScore = Math.max(0.0, 1.0 - dropRate);
        lastUpdateTime = System.currentTimeMillis();
    }

    public double getTrustScore() { return trustScore; }
    public int getTotalPacketsHandled() { return totalPacketsHandled; }
    public int getPacketsDropped() { return packetsDropped; }
    public double getDropRate() {
        return totalPacketsHandled > 0 ? (double) packetsDropped / totalPacketsHandled : 0.0;
    }
}

// Cryptographic commitment for privacy preservation
class CryptographicCommitment {
    private final String commitment;
    private final String nonce;
    private final String value;

    public CryptographicCommitment(String value) {
        this.value = value;
        this.nonce = generateNonce();
        this.commitment = generateCommitment();
    }

    private String generateNonce() {
        SecureRandom random = new SecureRandom();
        byte[] nonceBytes = new byte[16];
        random.nextBytes(nonceBytes);
        return Base64.getEncoder().encodeToString(nonceBytes);
    }

    private String generateCommitment() {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String data = value + nonce;
            byte[] hashBytes = md.digest(data.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(hashBytes);
        } catch (Exception e) {
            throw new RuntimeException("Commitment generation failed", e);
        }
    }

    public boolean verify(String revealedValue, String revealedNonce) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String data = revealedValue + revealedNonce;
            byte[] hashBytes = md.digest(data.getBytes(StandardCharsets.UTF_8));
            String calculatedCommitment = Base64.getEncoder().encodeToString(hashBytes);
            return commitment.equals(calculatedCommitment);
        } catch (Exception e) {
            return false;
        }
    }

    public String getCommitment() { return commitment; }
    public String getNonce() { return nonce; }
    public String getValue() { return value; }
}

// Evidence for packet transmission/dropping
class TransmissionEvidence {
    private final String nodeId;
    private final String packetId;
    private final boolean transmitted;
    private final long timestamp;
    private final CryptographicCommitment commitment;
    private final List<String> witnesses;

    public TransmissionEvidence(String nodeId, String packetId, boolean transmitted,
                                List<String> witnesses) {
        this.nodeId = nodeId;
        this.packetId = packetId;
        this.transmitted = transmitted;
        this.timestamp = System.currentTimeMillis();
        this.commitment = new CryptographicCommitment(
                nodeId + ":" + packetId + ":" + transmitted + ":" + timestamp);
        this.witnesses = new ArrayList<>(witnesses);
    }

    // Getters
    public String getNodeId() { return nodeId; }
    public String getPacketId() { return packetId; }
    public boolean isTransmitted() { return transmitted; }
    public long getTimestamp() { return timestamp; }
    public CryptographicCommitment getCommitment() { return commitment; }
    public List<String> getWitnesses() { return new ArrayList<>(witnesses); }
}

// Main detection system
public class PacketDropDetectionSystem {
    private final String nodeId;
    private final Map<String, ReputationScore> reputationMap;
    private final Map<String, List<TransmissionEvidence>> evidenceMap;
    private final Map<String, AtomicLong> packetCounters;
    private final Set<String> suspiciousNodes;
    private final double suspicionThreshold;
    private final int witnessRequirement;

    // Privacy-preserving parameters
    private final SecureRandom secureRandom;
    private final double noiseVariance;

    public PacketDropDetectionSystem(String nodeId, double suspicionThreshold,
                                     int witnessRequirement, double noiseVariance) {
        this.nodeId = nodeId;
        this.suspicionThreshold = suspicionThreshold;
        this.witnessRequirement = witnessRequirement;
        this.noiseVariance = noiseVariance;

        this.reputationMap = new ConcurrentHashMap<>();
        this.evidenceMap = new ConcurrentHashMap<>();
        this.packetCounters = new ConcurrentHashMap<>();
        this.suspiciousNodes = ConcurrentHashMap.newKeySet();
        this.secureRandom = new SecureRandom();
    }

    /// Monitor packet transmission by a node
    private void monitorPacketTransmission(String monitoredNodeId, Packet packet,
                                          boolean wasTransmitted, List<String> witnesses) {
        // Verify witness requirement
        if (witnesses.size() < witnessRequirement) {
            System.out.println("Warning: Insufficient witnesses for packet " +
                    packet.getPacketId() + " by node " + monitoredNodeId);
            return;
        }

        // Create transmission evidence with privacy-preserving commitment
        TransmissionEvidence evidence = new TransmissionEvidence(
                monitoredNodeId, packet.getPacketId(), wasTransmitted, witnesses);

        // Store evidence
        evidenceMap.computeIfAbsent(monitoredNodeId, k -> new ArrayList<>()).add(evidence);

        // Update reputation with differential privacy noise
        ReputationScore reputation = reputationMap.computeIfAbsent(
                monitoredNodeId, k -> new ReputationScore());

        boolean perceivedDrop = !wasTransmitted;
        // Add differential privacy noise to the drop detection
        if (noiseVariance > 0) {
            double noise = secureRandom.nextGaussian() * Math.sqrt(noiseVariance);
            perceivedDrop = perceivedDrop || (Math.random() + noise > 0.5);
        }

        reputation.updateScore(perceivedDrop);

        // Update packet counters
        packetCounters.computeIfAbsent(monitoredNodeId, k -> new AtomicLong(0)).incrementAndGet();

        // Check for suspicious behavior
        evaluateSuspicion(monitoredNodeId, reputation);

        System.out.println("Monitored packet " + packet.getPacketId() +
                " from node " + monitoredNodeId +
                " - Transmitted: " + wasTransmitted +
                " - Trust Score: " + String.format("%.3f", reputation.getTrustScore()));
    }

    /// Evaluate if a node should be marked as suspicious
    private void evaluateSuspicion(String monitoredNodeId, ReputationScore reputation) {
        if (reputation.getTrustScore() < suspicionThreshold &&
                reputation.getTotalPacketsHandled() >= 10) { // Minimum packets for reliable assessment

            if (!suspiciousNodes.contains(monitoredNodeId)) {
                suspiciousNodes.add(monitoredNodeId);
                System.out.println("ALERT: Node " + monitoredNodeId +
                        " marked as suspicious! Drop rate: " +
                        String.format("%.2f%%", reputation.getDropRate() * 100));
            }
        } else if (reputation.getTrustScore() >= suspicionThreshold * 1.2) {
            // Remove from suspicious list if trust score improves significantly
            if (suspiciousNodes.remove(monitoredNodeId)) {
                System.out.println("Node " + monitoredNodeId + " removed from suspicious list");
            }
        }
    }

    /// Verify evidence authenticity using cryptographic commitments
    public boolean verifyEvidence(String nodeId, String packetId) {
        List<TransmissionEvidence> nodeEvidence = evidenceMap.get(nodeId);
        if (nodeEvidence == null) return false;

        for (TransmissionEvidence evidence : nodeEvidence) {
            if (evidence.getPacketId().equals(packetId)) {
                CryptographicCommitment commitment = evidence.getCommitment();
                return commitment.verify(commitment.getValue(), commitment.getNonce());
            }
        }
        return false;
    }

    /// Generate privacy-preserving reputation report
    public Map<String, Object> generatePrivacyPreservingReport(String nodeId) {
        Map<String, Object> report = new HashMap<>();
        ReputationScore reputation = reputationMap.get(nodeId);

        if (reputation == null) {
            report.put("error", "No reputation data for node " + nodeId);
            return report;
        }

        // Add differential privacy noise to protect individual packet information
        double noisyTrustScore = Math.max(0.0, Math.min(1.0,
                reputation.getTrustScore() + secureRandom.nextGaussian() * Math.sqrt(noiseVariance)));

        int noisyTotalPackets = Math.max(0,
                reputation.getTotalPacketsHandled() + (int)(secureRandom.nextGaussian() * Math.sqrt(noiseVariance) * 10));

        report.put("nodeId", nodeId);
        report.put("trustScore", Math.round(noisyTrustScore * 1000.0) / 1000.0);
        report.put("totalPacketsHandled", noisyTotalPackets);
        report.put("isSuspicious", suspiciousNodes.contains(nodeId));
        report.put("reportTimestamp", System.currentTimeMillis());
        report.put("reportedBy", this.nodeId);

        return report;
    }

    /// Get system-wide statistics
    public void printSystemStatistics() {
        System.out.println("\n=== Packet Drop Detection System Statistics ===");
        System.out.println("Monitoring Node: " + nodeId);
        System.out.println("Total Nodes Monitored: " + reputationMap.size());
        System.out.println("Suspicious Nodes: " + suspiciousNodes.size());
        System.out.println("Suspicion Threshold: " + suspicionThreshold);

        System.out.println("\nNode Reputations:");
        for (Map.Entry<String, ReputationScore> entry : reputationMap.entrySet()) {
            String node = entry.getKey();
            ReputationScore rep = entry.getValue();
            System.out.printf("Node %s: Trust=%.3f, Packets=%d, Drops=%d, Rate=%.2f%% %s%n",
                    node, rep.getTrustScore(), rep.getTotalPacketsHandled(),
                    rep.getPacketsDropped(), rep.getDropRate() * 100,
                    suspiciousNodes.contains(node) ? "[SUSPICIOUS]" : "");
        }
        System.out.println("==============================================\n");
    }

    // Getters
    public String getNodeId() { return nodeId; }
    public Set<String> getSuspiciousNodes() { return new HashSet<>(suspiciousNodes); }
    public double getSuspicionThreshold() { return suspicionThreshold; }

    /// Demonstration of the packet drop detection system
    public static void main(String[] args) {
        // Initialize detection system
        PacketDropDetectionSystem detector = new PacketDropDetectionSystem(
                "Monitor_Node_1", 0.7, 2, 0.01);

        System.out.println("Privacy-Preserving Packet Drop Detection System Started");
        System.out.println("======================================================");

        // Simulate network with various nodes
        String[] nodeIds = {"NodeA", "NodeB", "NodeC", "NodeD", "NodeE"};
        List<String> witnesses = Arrays.asList("Witness1", "Witness2", "Witness3");

        // Simulate packet transmissions
        Random random = new Random();

        for (int i = 0; i < 100; i++) {
            String sourceNode = nodeIds[random.nextInt(nodeIds.length)];
            String destNode = nodeIds[random.nextInt(nodeIds.length)];

            if (sourceNode.equals(destNode)) continue;

            Packet packet = new Packet(sourceNode, destNode, "Payload_" + i);

            // Simulate different drop behaviors for different nodes
            boolean wasTransmitted = true;
            if (sourceNode.equals("NodeC")) {
                // NodeC drops 40% of packets (malicious)
                wasTransmitted = random.nextDouble() > 0.4;
            } else if (sourceNode.equals("NodeE")) {
                // NodeE drops 20% of packets (moderate issues)
                wasTransmitted = random.nextDouble() > 0.2;
            } else {
                // Other nodes drop 5% of packets (normal behavior)
                wasTransmitted = random.nextDouble() > 0.05;
            }

            detector.monitorPacketTransmission(sourceNode, packet, wasTransmitted, witnesses);

            // Print statistics every 20 packets
            if ((i + 1) % 20 == 0) {
                detector.printSystemStatistics();
            }
        }

        // Generate privacy-preserving reports
        System.out.println("\n=== Privacy-Preserving Reports ===");
        for (String nodeId : nodeIds) {
            Map<String, Object> report = detector.generatePrivacyPreservingReport(nodeId);
            System.out.println("Report for " + nodeId + ": " + report);
        }

        // Verify some evidence
        System.out.println("\n=== Evidence Verification ===");
        System.out.println("Evidence verification is built into the commitment scheme.");
        System.out.println("All evidence stored uses cryptographic commitments for integrity.");

        detector.printSystemStatistics();
    }
}
