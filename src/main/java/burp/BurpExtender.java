package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import com.github.os72.protocjar.Protoc;
import com.google.protobuf.ByteString;
import com.google.protobuf.DescriptorProtos;
import com.google.protobuf.Descriptors;
import com.google.protobuf.DynamicMessage;
import com.google.protobuf.UnknownFieldSet;
import com.google.protobuf.util.JsonFormat;

import javax.swing.*;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeCellRenderer;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreePath;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;


/**
 * Protobuf Decoder for Burp Suite (Montoya).
 *
 * Key features:
 * - Import .proto with protoc-jar; supports include dirs and google std types
 * - Map request path → protobuf message type ("Decode gRPC as…")
 * - Decode to JSON in a Suite tab
 * - One-click “Open decoded JSON in Repeater/Intruder” and auto re-encode on send
 * - Scanner integration to re-encode JSON payloads on the fly.
 * - Fuzzing extras: keep fields that aren’t in the .proto using special JSON notations:
 * 1) __unknown_fields: [ { "tag":123, "varint":1 }, { "tag":45, "bytes_b64":"AAEC" }, ... ]
 * 2) __uf: { "123": 1, "45:bytes_hex":"deadbeef", "46:text":"abc" }
 * 3) fuzz_<TAG>_<TYPE>: value   (e.g. "fuzz_51_varint": 7, "fuzz_9_text":"hi")
 *
 * Unknown fields are injected into the message’s UnknownFieldSet so they survive encoding.
 */
public class BurpExtender implements BurpExtension {

    // ===== Montoya =====
    private MontoyaApi api;
    private Logging log;

    // Toggle verbose extender output
    private static final boolean DEBUG = true;

    // ===== UI =====
    private JPanel mainPanel;
    private JCheckBox enableScannerCheckBox; // Checkbox for Scanner integration
    private JTextArea includeDirsArea;
    private JTextArea loadedTypesArea;
    private JTextArea decodedArea;
    private JComboBox<String> protocolComboBox;
    private JTextField hostField;
    private JSpinner portSpinner;
    private JTree serviceTree;

    // ===== State =====
    private final List<File> includeDirs = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, Descriptors.Descriptor> messageTypes = new HashMap<>();
    private final Map<String, String> pathToType = new HashMap<>();
    private final List<Descriptors.FileDescriptor> fileDescriptors = new ArrayList<>();


    // Helper headers that mark JSON tabs Repeater/Intruder should re-encode
    private static final String H_PROTO_TYPE     = "X-Proto-Message-Type";
    private static final String H_PROTO_MODE     = "X-Proto-Mode"; // "framed" or "raw"
    private static final String H_PROTO_ORIG_CT  = "X-Proto-Orig-Content-Type";
    private static final String H_PROTO_AUTO     = "X-Proto-Auto-Reencode"; // "1" => re-encode on send

    // Optional header to allow future behaviors (not used now, placeholder)
    @SuppressWarnings("unused")
    private static final String H_PROTO_FLAGS    = "X-Proto-Flags";

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.log = api.logging();

        api.extension().setName("gRPC Proto Decoder");
        log.logToOutput("gRPC Proto Decoder loaded.");

        buildUi();
        registerContextMenu();
        registerAutoReencodeHttpHandler(); // Re-encodes when H_PROTO_AUTO=1 (any tool), + Intruder/Scanner fallback
    }

    // ========================= UI =========================

    private void buildUi() {
        mainPanel = new JPanel(new BorderLayout());
        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JButton btnAddInclude = new JButton("Add include dir");
        JButton btnImport = new JButton("Import .proto files");
        JButton btnHelp = new JButton("Help");
        enableScannerCheckBox = new JCheckBox("Enable gRPC re-encoding for Scanner", false);
        enableScannerCheckBox.setToolTipText("If checked, requests from Scanner with a JSON body will be re-encoded to Protobuf.");

        btnAddInclude.addActionListener(e -> addIncludeDir());
        btnImport.addActionListener(e -> importProtos());
        btnHelp.addActionListener(e -> {
            decodedArea.setText(
                    "// Quick start\n" +
                            "// 1) Add include dirs (proto roots; eg C:\\\\googleapis if using google/api/*)\n" +
                            "// 2) Import .proto files\n" +
                            "// 3) In Repeater/Proxy, right-click the request → Decode gRPC as… (pick the REQUEST type)\n" +
                            "// 4) Right-click → Decode now (or Force-decode). See JSON/diagnostics below.\n" +
                            "// 5) Repeater: Open decoded JSON, edit, then just SEND (auto re-encodes) or use Encode JSON → Repeater.\n" +
                            "// 6) Intruder: Open decoded JSON in Intruder, add §positions§ in the JSON body; it auto re-encodes on send.\n" +
                            "// 7) Scanner: Check 'Enable gRPC re-encoding for Scanner', then from Intruder right-click -> 'Scan defined insertion points'.\n" +
                            "// RAW variants ignore gRPC 5-byte framing if your body is bare protobuf.\n" +
                            "// EXTRA FIELDS for fuzzing (survive re-encode even if not in .proto):\n" +
                            "//   a) \"__unknown_fields\": [ {\"tag\":123, \"varint\":1}, {\"tag\":45, \"bytes_b64\":\"AAEC\"} ]\n" +
                            "//   b) \"__uf\": { \"123\": 1, \"45:bytes_hex\":\"deadbeef\", \"46:text\":\"hello\" }\n" +
                            "//   c) \"fuzz_51_varint\": 7,  \"fuzz_52_bytes_hex\": \"aabbcc\",  \"fuzz_53_text\":\"hi\"\n" +
                            "//   Types supported: varint | fixed32 | fixed64 | bytes_b64 | bytes_hex | text\n"
            );
            decodedArea.setCaretPosition(0);
        });

        top.add(btnAddInclude);
        top.add(btnImport);
        top.add(btnHelp);
        top.add(enableScannerCheckBox);

        includeDirsArea = new JTextArea(6, 36);
        includeDirsArea.setEditable(false);

        loadedTypesArea = new JTextArea(10, 36);
        loadedTypesArea.setEditable(false);

        decodedArea = new JTextArea(28, 90);
        decodedArea.setEditable(false);

        JPanel left = new JPanel(new BorderLayout());
        left.add(new JLabel("Include directories"), BorderLayout.NORTH);
        left.add(new JScrollPane(includeDirsArea), BorderLayout.CENTER);

        JPanel centerTop = new JPanel(new BorderLayout());
        centerTop.add(new JLabel("Loaded message types"), BorderLayout.NORTH);
        centerTop.add(new JScrollPane(loadedTypesArea), BorderLayout.CENTER);

        JPanel centerBottom = new JPanel(new BorderLayout());
        centerBottom.add(new JLabel("Decoded JSON / Diagnostics"), BorderLayout.NORTH);
        centerBottom.add(new JScrollPane(decodedArea), BorderLayout.CENTER);

        JPanel center = new JPanel(new BorderLayout());
        center.add(centerTop, BorderLayout.NORTH);
        center.add(centerBottom, BorderLayout.CENTER);

        // --- Request Generator Panel (New) ---
        JPanel generatorPanel = new JPanel(new BorderLayout(5, 5));
        generatorPanel.setBorder(BorderFactory.createTitledBorder("Request Generator"));

        // Inputs panel
        JPanel inputsPanel = new JPanel();
        inputsPanel.setLayout(new BoxLayout(inputsPanel, BoxLayout.X_AXIS));
        protocolComboBox = new JComboBox<>(new String[]{"https", "http"});
        hostField = new JTextField("localhost", 20);
        portSpinner = new JSpinner(new SpinnerNumberModel(50051, 1, 65535, 1));
        inputsPanel.add(new JLabel("Target: "));
        inputsPanel.add(protocolComboBox);
        inputsPanel.add(Box.createHorizontalStrut(5));
        inputsPanel.add(hostField);
        inputsPanel.add(Box.createHorizontalStrut(5));
        inputsPanel.add(portSpinner);

        // Service tree
        serviceTree = new JTree(new DefaultMutableTreeNode("Import .proto files to see services"));
        serviceTree.setCellRenderer(new DefaultTreeCellRenderer() {
            @Override
            public Component getTreeCellRendererComponent(JTree tree, Object value, boolean sel, boolean expanded, boolean leaf, int row, boolean hasFocus) {
                super.getTreeCellRendererComponent(tree, value, sel, expanded, leaf, row, hasFocus);
                if (value instanceof DefaultMutableTreeNode) {
                    Object userObject = ((DefaultMutableTreeNode) value).getUserObject();
                    if (userObject instanceof Descriptors.MethodDescriptor) {
                        setText(((Descriptors.MethodDescriptor) userObject).getName());
                    }
                }
                return this;
            }
        });

        JScrollPane treeScrollPane = new JScrollPane(serviceTree);

        // Action button
        JButton createRequestButton = new JButton("Create Request in Repeater");
        createRequestButton.addActionListener(e -> createRequestInRepeater());

        generatorPanel.add(inputsPanel, BorderLayout.NORTH);
        generatorPanel.add(treeScrollPane, BorderLayout.CENTER);
        generatorPanel.add(createRequestButton, BorderLayout.SOUTH);
        // --- End of Request Generator Panel ---

        mainPanel.add(top, BorderLayout.NORTH);
        mainPanel.add(left, BorderLayout.WEST);
        mainPanel.add(center, BorderLayout.CENTER);
        mainPanel.add(generatorPanel, BorderLayout.EAST); // Add new panel to the right

        api.userInterface().registerSuiteTab("gRPC Proto Decoder", mainPanel);
        refreshIncludeDirsArea();
        refreshLoadedTypesArea();
    }

    private void refreshIncludeDirsArea() {
        StringBuilder sb = new StringBuilder();
        synchronized (includeDirs) {
            for (File f : includeDirs) {
                sb.append(f.getAbsolutePath()).append("\n");
            }
        }
        includeDirsArea.setText(sb.toString());
    }

    private void refreshLoadedTypesArea() {
        List<String> names = new ArrayList<>(messageTypes.keySet());
        Collections.sort(names);
        StringBuilder sb = new StringBuilder();
        sb.append("Count: ").append(names.size()).append("\n");
        for (String n : names) sb.append(n).append("\n");
        loadedTypesArea.setText(sb.toString());
    }

    // ====================== Context Menu ======================

    private void registerContextMenu() {
        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                // Build selection list
                List<HttpRequestResponse> combined = new ArrayList<>(event.selectedRequestResponses());
                event.messageEditorRequestResponse().ifPresent((MessageEditorHttpRequestResponse x) -> {
                    HttpRequestResponse rr = x.requestResponse();
                    if (rr != null) combined.add(rr);
                });

                // Dedup
                Set<Integer> seen = new HashSet<>();
                List<HttpRequestResponse> selected = new ArrayList<>();
                for (HttpRequestResponse h : combined) {
                    int key = Objects.hash(h.request() != null ? h.request().url() : "", h.hashCode());
                    if (seen.add(key)) selected.add(h);
                }
                final List<HttpRequestResponse> sel = Collections.unmodifiableList(selected);
                dbg("ContextMenu selection count=" + sel.size());

                List<Component> items = new ArrayList<>();

                // Decode gRPC as...
                JMenu decodeMenu = new JMenu("Decode gRPC as...");
                final List<String> typeNames = new ArrayList<>(messageTypes.keySet());
                Collections.sort(typeNames);
                for (String type : typeNames) {
                    JMenuItem mi = new JMenuItem(type);
                    mi.addActionListener(a -> {
                        if (sel.isEmpty()) {
                            JOptionPane.showMessageDialog(mainPanel,
                                    "No request/response is selected.\nRight-click a request row OR inside the editor.",
                                    "gRPC Proto Decoder", JOptionPane.WARNING_MESSAGE);
                            dbg("Associated 0 item(s) with type " + type + " (no selection).");
                            return;
                        }
                        int count = 0;
                        for (HttpRequestResponse hrr : sel) {
                            String keyPath = normalizeKey(hrr.request());
                            pathToType.put(keyPath, type);
                            count++;
                            dbg("Mapped [" + keyPath + "] -> " + type);
                        }
                        log.logToOutput("Associated " + count + " item(s) with type " + type);
                        decodeListIntoTab(sel, false, false);
                    });
                    decodeMenu.add(mi);
                }
                decodeMenu.setEnabled(!typeNames.isEmpty() && !sel.isEmpty());
                items.add(decodeMenu);

                // Decode now (framed)
                JMenuItem decodeNow = new JMenuItem("Decode now (to gRPC Proto Decoder tab)");
                decodeNow.setEnabled(!sel.isEmpty());
                decodeNow.addActionListener(a -> decodeListIntoTab(sel, false, false));
                items.add(decodeNow);

                // Repeater JSON workflow
                JMenuItem openJsonRep = new JMenuItem("Open decoded JSON in Repeater (auto re-encode on send)");
                openJsonRep.setEnabled(!sel.isEmpty());
                openJsonRep.addActionListener(a -> openDecodedJsonInRepeater(sel)); // adds H_PROTO_AUTO=1
                items.add(openJsonRep);

                JMenuItem encodeJsonRep = new JMenuItem("Encode current JSON → Repeater (new tab)");
                encodeJsonRep.setEnabled(!sel.isEmpty());
                encodeJsonRep.addActionListener(a -> encodeCurrentJsonToRepeater(sel));
                items.add(encodeJsonRep);

                // Intruder JSON workflow (auto re-encode on send)
                JMenuItem openJsonIntr = new JMenuItem("Open decoded JSON in Intruder (auto re-encode on send)");
                openJsonIntr.setEnabled(!sel.isEmpty());
                openJsonIntr.addActionListener(a -> openDecodedJsonInIntruder(sel));
                items.add(openJsonIntr);

                return items;
            }
        });
    }

    private String normalizeKey(HttpRequest req) {
        if (req == null) return "";
        String url = req.url();
        try {
            String path = new URI(url).getPath();
            if (path == null || path.isEmpty()) path = "/";
            return path.toLowerCase(Locale.ROOT);
        } catch (Exception ignored) {
            int idx = url.indexOf("://");
            String rest = (idx > 0) ? url.substring(idx + 3) : url;
            idx = rest.indexOf('/');
            String path = (idx >= 0) ? rest.substring(idx) : "/";
            return path.toLowerCase(Locale.ROOT);
        }
    }

    private void dumpFrameInfo(List<HttpRequestResponse> selected) {
        for (HttpRequestResponse hrr : selected) {
            StringBuilder d = new StringBuilder();
            d.append("== Frame info: ").append(hrr.request().url()).append("\n");
            byte[] payload = extractDecodedGrpcPayload(hrr, d);
            if (payload == null) {
                d.append("No payload decoded.\n");
            } else {
                d.append("Decoded payload length: ").append(payload.length).append("\n");
                d.append("First 32 bytes: ").append(hexPrefix(payload, 32)).append("\n");
            }
            log.logToOutput(d.toString());
        }
    }

    // ====================== Decode → suite tab ======================

    private void decodeListIntoTab(List<HttpRequestResponse> list, boolean allowGuess, boolean raw) {
        if (list == null || list.isEmpty()) {
            decodedArea.setText("// Nothing selected.\n");
            return;
        }
        HttpRequestResponse hrr = list.get(0);
        HttpRequest req = hrr.request();
        String key = normalizeKey(req);
        String mappedType = pathToType.get(key);

        StringBuilder diag = new StringBuilder();
        diag.append("// URL: ").append(req.url()).append("\n");
        diag.append("// Path key: ").append(key).append("\n");
        diag.append("// Types loaded: ").append(messageTypes.size()).append("\n");
        if (mappedType != null) {
            diag.append("// Mapped type: ").append(mappedType).append("\n");
        } else {
            diag.append("// No mapped type for this path.\n");
        }

        byte[] payload = raw ? extractRawBody(hrr, diag) : extractDecodedGrpcPayload(hrr, diag);
        if (payload == null) {
            decodedArea.setText(diag.append("// No protobuf payload decoded.\n").toString());
            decodedArea.setCaretPosition(0);
            return;
        }
        diag.append("// Payload len: ").append(payload.length).append("\n");
        diag.append("// Payload[0..16]: ").append(hexPrefix(payload, 16)).append("\n\n");

        if (mappedType != null) {
            Descriptors.Descriptor desc = messageTypes.get(mappedType);
            if (desc == null) {
                diag.append("// Descriptor not found for ").append(mappedType).append("\n");
            } else {
                try {
                    DynamicMessage msg = DynamicMessage.parseFrom(desc, payload);
                    String json = JsonFormat.printer().includingDefaultValueFields().print(msg);
                    diag.append(json);
                    decodedArea.setText(diag.toString());
                    decodedArea.setCaretPosition(0);
                    return;
                } catch (Exception e) {
                    diag.append("Failed with mapped type (").append(mappedType).append("): ").append(e.getMessage()).append("\n");
                }
            }
        }

        if (allowGuess) {
            String guessed = tryGuessType(payload);
            if (guessed != null) {
                diag.append("\n// GUESSED TYPE: ").append(guessed).append("\n");
                Descriptors.Descriptor desc = messageTypes.get(guessed);
                try {
                    DynamicMessage msg = DynamicMessage.parseFrom(desc, payload);
                    String json = JsonFormat.printer().includingDefaultValueFields().print(msg);
                    diag.append(json);
                } catch (Exception e) {
                    diag.append("// Guess parse failed: ").append(e.getMessage()).append("\n");
                }
            } else {
                diag.append("// Guessing: no message type parsed this payload.\n");
            }
        } else {
            diag.append("// Tip: Use 'Force-decode' if unsure which message type this is.\n");
        }

        decodedArea.setText(diag.toString());
        decodedArea.setCaretPosition(0);
    }

    private String tryGuessType(byte[] payload) {
        List<String> names = new ArrayList<>(messageTypes.keySet());
        Collections.sort(names);
        for (String n : names) {
            Descriptors.Descriptor d = messageTypes.get(n);
            if (d == null) continue;
            try {
                DynamicMessage.parseFrom(d, payload);
                return n;
            } catch (Exception ignored) {}
        }
        return null;
    }

    private static String hexPrefix(byte[] data, int max) {
        int n = Math.min(max, data.length);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) {
            sb.append(String.format("%02x", data[i]));
            if (i + 1 < n) sb.append(' ');
        }
        return sb.toString();
    }

    // ====================== Repeater helpers ======================

    private void openDecodedJsonInRepeater(List<HttpRequestResponse> selected) {
        if (selected == null || selected.isEmpty()) {
            log.logToError("Nothing selected.");
            return;
        }

        // Prevent trying to decode an already-decoded request
        HttpRequest req = selected.get(0).request();
        String contentType = header(req, "content-type");
        if (contentType != null && contentType.toLowerCase().contains("application/json")) {
            JOptionPane.showMessageDialog(mainPanel,
                    "This request appears to be already decoded as JSON.\n\n" +
                            "To modify and re-send this JSON, simply edit it and click 'Send'.\n" +
                            "To start over, please use the original binary gRPC request.",
                    "Already Decoded",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        HttpRequestResponse original = selected.get(0);
        String pathKey = normalizeKey(req);

        String mappedType = pathToType.get(pathKey);
        if (mappedType == null) {
            mappedType = promptForType("Select message type for this request path:\n" + pathKey);
            if (mappedType == null) return;
            pathToType.put(pathKey, mappedType);
        }

        Descriptors.Descriptor desc = messageTypes.get(mappedType);
        if (desc == null) {
            JOptionPane.showMessageDialog(mainPanel, "Descriptor not loaded for: " + mappedType, "gRPC Proto Decoder", JOptionPane.ERROR_MESSAGE);
            return;
        }

        StringBuilder diag = new StringBuilder();
        byte[] payload = extractDecodedGrpcPayload(original, diag);
        if (payload == null) {
            JOptionPane.showMessageDialog(mainPanel, "Could not decode payload.\n\n" + diag, "gRPC Proto Decoder", JOptionPane.ERROR_MESSAGE);
            return;
        }

        String json;
        try {
            DynamicMessage msg = DynamicMessage.parseFrom(desc, payload);
            json = JsonFormat.printer().includingDefaultValueFields().print(msg);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(mainPanel, "Decode failed: " + e.getMessage(), "gRPC Proto Decoder", JOptionPane.ERROR_MESSAGE);
            return;
        }

        HttpRequest jsonReq = req.withBody(ByteArray.byteArray(json.getBytes(StandardCharsets.UTF_8)));
        try {
            jsonReq = jsonReq.withUpdatedHeader(HttpHeader.httpHeader("Content-Type", "application/json"));
            jsonReq = jsonReq.withAddedHeader(HttpHeader.httpHeader(H_PROTO_TYPE, mappedType));
            jsonReq = jsonReq.withAddedHeader(HttpHeader.httpHeader(H_PROTO_MODE, "framed"));
            String origCt = header(req, "content-type");
            if (origCt != null) jsonReq = jsonReq.withAddedHeader(HttpHeader.httpHeader(H_PROTO_ORIG_CT, origCt));
            // NEW: mark for auto re-encode even from Repeater
            jsonReq = jsonReq.withAddedHeader(HttpHeader.httpHeader(H_PROTO_AUTO, "1"));
        } catch (Throwable ignored) {}

        try {
            api.repeater().sendToRepeater(jsonReq);
            log.logToOutput("Opened decoded JSON in Repeater (auto re-encode on send). Type=" + mappedType);
        } catch (Throwable t) {
            log.logToError("Unable to send JSON request to Repeater: " + t.getMessage());
        }
    }

    private void encodeCurrentJsonToRepeater(List<HttpRequestResponse> selected) {
        if (selected == null || selected.isEmpty()) {
            log.logToError("Nothing selected.");
            return;
        }
        HttpRequestResponse current = selected.get(0);
        HttpRequest req = current.request();
        String typeName = header(req, H_PROTO_TYPE);
        if (typeName == null) {
            String mapped = pathToType.get(normalizeKey(req));
            if (mapped == null) mapped = promptForType("Select message type to encode this JSON:");
            typeName = mapped;
        }
        if (typeName == null) {
            JOptionPane.showMessageDialog(mainPanel, "No message type selected.", "gRPC Proto Decoder", JOptionPane.WARNING_MESSAGE);
            return;
        }

        Descriptors.Descriptor desc = messageTypes.get(typeName);
        if (desc == null) {
            JOptionPane.showMessageDialog(mainPanel, "Descriptor not loaded for: " + typeName, "gRPC Proto Decoder", JOptionPane.ERROR_MESSAGE);
            return;
        }

        String json = new String(req.body().getBytes(), StandardCharsets.UTF_8);
        byte[] pb = encodeJsonToProtobuf(desc, json);
        if (pb == null) {
            JOptionPane.showMessageDialog(mainPanel, "Failed to encode JSON. See Extender output.", "gRPC Proto Decoder", JOptionPane.ERROR_MESSAGE);
            return;
        }

        boolean framed = true;
        String mode = header(req, H_PROTO_MODE);
        if (mode != null && mode.equalsIgnoreCase("raw")) framed = false;

        byte[] body = framed ? grpcFrame(pb) : pb;
        HttpRequest out = req.withBody(ByteArray.byteArray(body));
        try {
            String orig = header(req, H_PROTO_ORIG_CT);
            String ct = (orig != null) ? orig : (framed ? "application/grpc" : "application/octet-stream");
            if (orig != null && orig.toLowerCase(Locale.ROOT).contains("grpc-web-text")) {
                String b64 = Base64.getEncoder().encodeToString(body);
                out = out.withBody(ByteArray.byteArray(b64.getBytes(StandardCharsets.ISO_8859_1)));
            }
            out = out.withUpdatedHeader(HttpHeader.httpHeader("Content-Type", ct));
            out = out.withRemovedHeader(H_PROTO_TYPE);
            out = out.withRemovedHeader(H_PROTO_MODE);
            out = out.withRemovedHeader(H_PROTO_ORIG_CT);
            out = out.withRemovedHeader(H_PROTO_AUTO);
        } catch (Throwable ignored) {}

        try {
            api.repeater().sendToRepeater(out);
            log.logToOutput("Encoded JSON → protobuf and opened in Repeater (new tab). Type=" + typeName + " framed=" + framed);
        } catch (Throwable t) {
            log.logToError("Unable to send encoded request to Repeater: " + t.getMessage());
        }
    }

    // ====================== Intruder JSON workflow ======================

    private void openDecodedJsonInIntruder(List<HttpRequestResponse> selected) {
        if (selected == null || selected.isEmpty()) {
            log.logToError("Nothing selected.");
            return;
        }

        // Prevent trying to decode an already-decoded request
        HttpRequest req = selected.get(0).request();
        String contentType = header(req, "content-type");
        if (contentType != null && contentType.toLowerCase().contains("application/json")) {
            JOptionPane.showMessageDialog(mainPanel,
                    "This request appears to be already decoded as JSON.\n\n" +
                            "To send this JSON to Intruder, please use Burp's built-in context menu.",
                    "Already Decoded",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        HttpRequestResponse original = selected.get(0);
        String pathKey = normalizeKey(req);

        String mappedType = pathToType.get(pathKey);
        if (mappedType == null) {
            mappedType = promptForType("Select message type for this request path:\n" + pathKey);
            if (mappedType == null) return;
            pathToType.put(pathKey, mappedType);
        }

        Descriptors.Descriptor desc = messageTypes.get(mappedType);
        if (desc == null) {
            JOptionPane.showMessageDialog(mainPanel, "Descriptor not loaded for: " + mappedType, "gRPC Proto Decoder", JOptionPane.ERROR_MESSAGE);
            return;
        }

        StringBuilder diag = new StringBuilder();
        byte[] payload = extractDecodedGrpcPayload(original, diag);
        if (payload == null) {
            JOptionPane.showMessageDialog(mainPanel, "Could not decode payload.\n\n" + diag, "gRPC Proto Decoder", JOptionPane.ERROR_MESSAGE);
            return;
        }

        String json;
        try {
            DynamicMessage msg = DynamicMessage.parseFrom(desc, payload);
            json = JsonFormat.printer().includingDefaultValueFields().print(msg);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(mainPanel, "Decode failed: " + e.getMessage(), "gRPC Proto Decoder", JOptionPane.ERROR_MESSAGE);
            return;
        }

        HttpRequest jsonReq = req.withBody(ByteArray.byteArray(json.getBytes(StandardCharsets.UTF_8)));
        try {
            jsonReq = jsonReq.withUpdatedHeader(HttpHeader.httpHeader("Content-Type", "application/json"));
            jsonReq = jsonReq.withAddedHeader(HttpHeader.httpHeader(H_PROTO_TYPE, mappedType));
            jsonReq = jsonReq.withAddedHeader(HttpHeader.httpHeader(H_PROTO_MODE, "framed"));
            String origCt = header(req, "content-type");
            if (origCt != null) jsonReq = jsonReq.withAddedHeader(HttpHeader.httpHeader(H_PROTO_ORIG_CT, origCt));
            jsonReq = jsonReq.withAddedHeader(HttpHeader.httpHeader(H_PROTO_AUTO, "1")); // opt-in for Intruder
        } catch (Throwable ignored) {}

        try {
            api.intruder().sendToIntruder(jsonReq);
            log.logToOutput("Opened decoded JSON in Intruder. Add §positions§ in the JSON body. " +
                    "It will be re-encoded on send. Type=" + mappedType);
        } catch (Throwable t) {
            log.logToError("Unable to send JSON request to Intruder: " + t.getMessage());
        }
    }

    // ====================== HTTP handler (auto re-encode) ======================

    private void registerAutoReencodeHttpHandler() {
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent ev) {
                ToolType tool = null;
                try {
                    ToolSource src = ev.toolSource();
                    if (src != null) tool = src.toolType();
                } catch (Throwable ignored) {}

                HttpRequest req = getRequestFromEvent(ev);
                if (req == null) {
                    return RequestToBeSentAction.continueWith(safeNoChange(ev));
                }

                String helperType = header(req, H_PROTO_TYPE);
                String auto = header(req, H_PROTO_AUTO);
                String mode = header(req, H_PROTO_MODE);

                // --- Fallback logic for Intruder and Scanner ---
                // This block ensures that if our helper headers are missing, but the tool is
                // Intruder or an enabled Scanner, we attempt to set the flags for re-encoding.
                if (helperType == null || auto == null) {
                    boolean isIntruder = (tool == ToolType.INTRUDER);
                    boolean isScanner = (tool == ToolType.SCANNER && enableScannerCheckBox.isSelected());

                    if (isIntruder || isScanner) {
                        String pathKey = normalizeKey(req);
                        String mapped = pathToType.get(pathKey);
                        if (mapped != null && looksLikeJson(req.body().getBytes())) {
                            if (helperType == null) helperType = mapped;
                            if (auto == null) auto = "1";
                            if (mode == null) mode = "framed";
                            dbg("Fallback(" + (isIntruder ? "INTRUDER" : "SCANNER") + "): Enabled re-encoding for path " + pathKey);
                        }
                    }
                }

                if (DEBUG) {
                    String bodyPreview = safePreview(req.body().getBytes(), 80);
                    dbg("HttpHandler(toBeSent): tool=" + tool + " auto=" + auto +
                            " helperType=" + helperType + " mode=" + mode + " bodyPreview=" + bodyPreview);
                }

                // --- Main re-encoding logic ---
                // Re-encode only when explicitly marked (either by header or fallback logic).
                if (!"1".equals(auto) || helperType == null) {
                    return RequestToBeSentAction.continueWith(req);
                }

                Descriptors.Descriptor desc = messageTypes.get(helperType);
                if (desc == null) {
                    log.logToError("Auto re-encode: descriptor not found for " + helperType);
                    return RequestToBeSentAction.continueWith(req);
                }

                String json = new String(req.body().getBytes(), StandardCharsets.UTF_8);
                byte[] pb = encodeJsonToProtobuf(desc, json);
                if (pb == null) {
                    dbg("Auto re-encode: JSON parse/encode failed for tool " + tool + ". Passing through.");
                    return RequestToBeSentAction.continueWith(req);
                }

                boolean framed = !"raw".equalsIgnoreCase(mode);
                byte[] body = framed ? grpcFrame(pb) : pb;

                // Determine the final Content-Type
                String orig = header(req, H_PROTO_ORIG_CT);
                String currentCt = header(req, "content-type");
                String newCt;
                if (orig != null) {
                    newCt = orig;
                } else if (currentCt != null && currentCt.toLowerCase(Locale.ROOT).contains("grpc-web-text")) {
                    newCt = currentCt; // preserve
                } else if (currentCt != null && currentCt.toLowerCase(Locale.ROOT).contains("grpc-web")) {
                    newCt = currentCt; // preserve grpc-web
                } else {
                    newCt = (framed ? "application/grpc" : "application/octet-stream");
                }

                // grpc-web-text needs base64
                if (newCt.toLowerCase(Locale.ROOT).contains("grpc-web-text")) {
                    String b64 = Base64.getEncoder().encodeToString(body);
                    body = b64.getBytes(StandardCharsets.ISO_8859_1);
                    dbg("Auto re-encode: grpc-web-text → base64 body, len=" + body.length);
                }

                HttpRequest out = req.withBody(ByteArray.byteArray(body));
                try {
                    out = out.withUpdatedHeader(HttpHeader.httpHeader("Content-Type", newCt));
                    out = out.withRemovedHeader(H_PROTO_TYPE);
                    out = out.withRemovedHeader(H_PROTO_MODE);
                    out = out.withRemovedHeader(H_PROTO_ORIG_CT);
                    out = out.withRemovedHeader(H_PROTO_AUTO);
                } catch (Throwable ignored) {}

                dbg("Auto re-encode: done. tool=" + tool + " framed=" + framed + " CT=" + newCt + " bodyLen=" + out.body().length());
                return RequestToBeSentAction.continueWith(out);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived ev) {
                // We don't alter responses; just pass them on unchanged
                HttpResponse resp = getResponseFromEvent(ev);
                return ResponseReceivedAction.continueWith(resp != null ? resp : null);
            }
        });
    }

    /**
     * STRICT request getter: only call known getters (request/httpRequest).
     * Do NOT scan arbitrary methods (that caused accidental calls like withDefaultHeaders()).
     */
    private HttpRequest getRequestFromEvent(HttpRequestToBeSent ev) {
        // ev.request()
        try {
            Method m = ev.getClass().getMethod("request");
            Object r = m.invoke(ev);
            if (r instanceof HttpRequest) return (HttpRequest) r;
        } catch (Throwable ignored) {}
        // ev.httpRequest()
        try {
            Method m2 = ev.getClass().getMethod("httpRequest");
            Object r = m2.invoke(ev);
            if (r instanceof HttpRequest) return (HttpRequest) r;
        } catch (Throwable ignored) {}
        // Last-resort: look for a field of type HttpRequest (read-only; no method calls)
        try {
            for (Field f : ev.getClass().getDeclaredFields()) {
                if (HttpRequest.class.isAssignableFrom(f.getType())) {
                    f.setAccessible(true);
                    Object r = f.get(ev);
                    if (r instanceof HttpRequest) return (HttpRequest) r;
                }
            }
        } catch (Throwable ignored) {}
        dbg("getRequestFromEvent: could not resolve request on " + ev.getClass().getName());
        return null;
    }

    /**
     * STRICT response getter: only call known getters (response/httpResponse).
     */
    private HttpResponse getResponseFromEvent(HttpResponseReceived ev) {
        try {
            Method m = ev.getClass().getMethod("response");
            Object r = m.invoke(ev);
            if (r instanceof HttpResponse) return (HttpResponse) r;
        } catch (Throwable ignored) {}
        try {
            Method m2 = ev.getClass().getMethod("httpResponse");
            Object r = m2.invoke(ev);
            if (r instanceof HttpResponse) return (HttpResponse) r;
        } catch (Throwable ignored) {}
        // Field fallback
        try {
            for (Field f : ev.getClass().getDeclaredFields()) {
                if (HttpResponse.class.isAssignableFrom(f.getType())) {
                    f.setAccessible(true);
                    Object r = f.get(ev);
                    if (r instanceof HttpResponse) return (HttpResponse) r;
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    /**
     * When we can't obtain the request object, return a non-null no-op choice.
     * We do this by returning the original request via field fallback if possible;
     * if not, we construct a minimal equivalent by NOT changing anything.
     */
    private HttpRequest safeNoChange(HttpRequestToBeSent ev) {
        HttpRequest r = getRequestFromEvent(ev);
        if (r != null) return r;
        return null;
    }

    // ====================== JSON/Proto helpers ======================

    private String promptForType(String title) {
        if (messageTypes.isEmpty()) {
            JOptionPane.showMessageDialog(mainPanel,
                    "No message types loaded. Import your .proto files first.",
                    "gRPC Proto Decoder", JOptionPane.ERROR_MESSAGE);
            return null;
        }
        List<String> names = new ArrayList<>(messageTypes.keySet());
        Collections.sort(names);
        return (String) JOptionPane.showInputDialog(
                mainPanel,
                title,
                "gRPC Proto Decoder",
                JOptionPane.PLAIN_MESSAGE,
                null,
                names.toArray(new String[0]),
                names.get(0));
    }

    /**
     * Encode JSON → protobuf using the known descriptor, with fuzzing-friendly behaviors:
     * 1) parser().ignoringUnknownFields() so unknown named keys are ignored (won’t break).
     * 2) Inject unknown wire fields via:
     * - __unknown_fields: [ {...}, ... ]
     * - __uf: { "tag[:type]": value, ... }
     * - fuzz_<TAG>_<TYPE>: value
     */
    private byte[] encodeJsonToProtobuf(Descriptors.Descriptor desc, String json) {
        try {
            DynamicMessage.Builder b = DynamicMessage.newBuilder(desc);
            // Merge known fields; unknown named keys are ignored by the protobuf JSON parser.
            JsonFormat.parser().ignoringUnknownFields().merge(json, b);
            // Merge our extra unknown-field notations
            UnknownFieldSet u1 = parseUnknownFieldsFromJson(json); // legacy array form
            UnknownFieldSet u2 = parseUnknownFieldsFromJsonShorthand(json); // __uf and fuzz_* helpers
            UnknownFieldSet.Builder ub = UnknownFieldSet.newBuilder();
            if (u1 != null) mergeUnknownFieldSets(ub, u1);
            if (u2 != null) mergeUnknownFieldSets(ub, u2);
            UnknownFieldSet merged = ub.build();
            if (!merged.asMap().isEmpty()) {
                b.mergeUnknownFields(merged);
                dbg("Merged unknown fuzz fields: tags=" + merged.asMap().keySet());
            }

            DynamicMessage msg = b.build();
            return msg.toByteArray();
        } catch (Exception e) {
            log.logToError("JSON->Protobuf encode failed: " + e.getMessage());
            return null;
        }
    }

    private static void mergeUnknownFieldSets(UnknownFieldSet.Builder into, UnknownFieldSet from) {
        for (Map.Entry<Integer, UnknownFieldSet.Field> e : from.asMap().entrySet()) {
            into.mergeField(e.getKey(), e.getValue());
        }
    }

    /**
     * Legacy array form:
     * "__unknown_fields": [
     * {"tag":123, "varint":1},
     * {"tag":45, "bytes_b64":"AAEC"},
     * {"tag":46, "bytes_hex":"deadbeef"},
     * {"tag":47, "text":"hello"},
     * {"tag":48, "fixed32":"0x01020304"},
     * {"tag":49, "fixed64":"0x0102030405060708"}
     * ]
     */
    private UnknownFieldSet parseUnknownFieldsFromJson(String json) {
        try {
            // Find the array content
            Pattern pArray = Pattern.compile("\"__unknown_fields\"\\s*:\\s*\\[(.*?)]", Pattern.DOTALL);
            Matcher mArray = pArray.matcher(json);
            if (!mArray.find()) return null;
            String arrayBody = mArray.group(1);

            // Split into object-like chunks { ... }
            List<String> objects = new ArrayList<>();
            int depth = 0;
            int start = -1;
            for (int i = 0; i < arrayBody.length(); i++) {
                char c = arrayBody.charAt(i);
                if (c == '{') {
                    if (depth == 0) start = i;
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0 && start >= 0) {
                        objects.add(arrayBody.substring(start, i + 1));
                        start = -1;
                    }
                }
            }
            if (objects.isEmpty()) return null;

            UnknownFieldSet.Builder ufs = UnknownFieldSet.newBuilder();
            Pattern pTag = Pattern.compile("\"tag\"\\s*:\\s*(\\d+)");
            Pattern pVarint = Pattern.compile("\"varint\"\\s*:\\s*(-?\\d+)");
            Pattern pFixed32 = Pattern.compile("\"fixed32\"\\s*:\\s*\"(.*?)\"");
            Pattern pFixed64 = Pattern.compile("\"fixed64\"\\s*:\\s*\"(.*?)\"");
            Pattern pB64 = Pattern.compile("\"bytes_b64\"\\s*:\\s*\"([A-Za-z0-9+/=]+)\"");
            Pattern pHex = Pattern.compile("\"bytes_hex\"\\s*:\\s*\"([0-9a-fA-F]+)\"");
            Pattern pText = Pattern.compile("\"text\"\\s*:\\s*\"(.*?)\"", Pattern.DOTALL);

            for (String obj : objects) {
                try {
                    Matcher mt = pTag.matcher(obj);
                    if (!mt.find()) continue; // tag is required
                    int tag = Integer.parseInt(mt.group(1));
                    UnknownFieldSet.Field.Builder fb = UnknownFieldSet.Field.newBuilder();
                    boolean added = false;

                    Matcher mv = pVarint.matcher(obj);
                    if (mv.find()) {
                        long v = Long.parseLong(mv.group(1));
                        fb.addVarint(v);
                        added = true;
                    }

                    Matcher mf32 = pFixed32.matcher(obj);
                    if (mf32.find()) {
                        String s = mf32.group(1).trim();
                        int v = parseIntFlexible(s);
                        fb.addFixed32(v);
                        added = true;
                    }

                    Matcher mf64 = pFixed64.matcher(obj);
                    if (mf64.find()) {
                        String s = mf64.group(1).trim();
                        long v = parseLongFlexible(s);
                        fb.addFixed64(v);
                        added = true;
                    }

                    Matcher mb64 = pB64.matcher(obj);
                    if (mb64.find()) {
                        byte[] bytes = Base64.getDecoder().decode(mb64.group(1));
                        fb.addLengthDelimited(ByteString.copyFrom(bytes));
                        added = true;
                    }

                    Matcher mhex = pHex.matcher(obj);
                    if (mhex.find()) {
                        byte[] bytes = hexToBytes(mhex.group(1));
                        fb.addLengthDelimited(ByteString.copyFrom(bytes));
                        added = true;
                    }

                    Matcher mtxt = pText.matcher(obj);
                    if (mtxt.find()) {
                        byte[] bytes = mtxt.group(1).getBytes(StandardCharsets.UTF_8);
                        fb.addLengthDelimited(ByteString.copyFrom(bytes));
                        added = true;
                    }

                    if (added) {
                        ufs.addField(tag, fb.build());
                    }
                } catch (Throwable ignored) {
                    // skip malformed item
                }
            }
            UnknownFieldSet built = ufs.build();
            return built.asMap().isEmpty() ? null : built;
        } catch (Throwable t) {
            dbg("parseUnknownFieldsFromJson error: " + t.getMessage());
            return null;
        }
    }

    /**
     * Shorthand helpers:
     * "__uf": {
     * "123": 1,
     * "45:bytes_hex": "deadbeef",
     * "46:text": "hello",
     * "47:fixed32": "0x01020304",
     * "48:fixed64": "0x0102030405060708",
     * "49:bytes_b64": "AAEC"
     * }
     *
     * and at top-level anywhere:
     * "fuzz_51_varint": 7,
     * "fuzz_52_bytes_hex": "aabbcc",
     * "fuzz_53_text": "hi"
     */
    private UnknownFieldSet parseUnknownFieldsFromJsonShorthand(String json) {
        UnknownFieldSet.Builder out = UnknownFieldSet.newBuilder();
        boolean addedAny = false;

        // --- A) __uf object ---
        try {
            int ufIdx = indexOfKeyObject(json, "__uf");
            if (ufIdx >= 0) {
                String obj = extractObjectBodyAt(json, ufIdx);
                if (obj != null) {
                    // Match "key": value  where value is "string" or number
                    Pattern entry = Pattern.compile("\"([^\"]+)\"\\s*:\\s*(\"(.*?)\"|-?\\d+)", Pattern.DOTALL);
                    Matcher me = entry.matcher(obj);
                    while (me.find()) {
                        String key = me.group(1);            // tag[:type]
                        String rawVal = me.group(2);         // "str" or number token
                        String strVal = me.group(3);         // inside quotes (may be null)
                        boolean isNumber = (strVal == null);

                        // Parse tag[:type]
                        int tag;
                        String type = null;
                        String[] parts = key.split(":");
                        try {
                            tag = Integer.parseInt(parts[0].trim());
                        } catch (Exception e) {
                            continue;
                        }
                        if (parts.length > 1) type = parts[1].trim().toLowerCase(Locale.ROOT);

                        // Decide wire type and add
                        UnknownFieldSet.Field.Builder fb = UnknownFieldSet.Field.newBuilder();
                        boolean ok = false;

                        if (type == null) {
                            // Infer type
                            if (isNumber) {
                                long v = Long.parseLong(rawVal);
                                fb.addVarint(v);
                                ok = true;
                            } else if (looksLikeHex(strVal)) {
                                byte[] bytes = hexToBytes(strVal);
                                fb.addLengthDelimited(ByteString.copyFrom(bytes));
                                ok = true;
                            } else if (looksLikeBase64(strVal)) {
                                try {
                                    byte[] bytes = Base64.getDecoder().decode(strVal);
                                    fb.addLengthDelimited(ByteString.copyFrom(bytes));
                                    ok = true;
                                } catch (Exception ignored) {
                                    // fall through to text
                                }
                            }
                            if (!ok) {
                                fb.addLengthDelimited(ByteString.copyFrom(strVal.getBytes(StandardCharsets.UTF_8)));
                                ok = true;
                            }
                        } else {
                            switch (type) {
                                case "varint": {
                                    long v = isNumber ? Long.parseLong(rawVal) : parseLongFlexible(strVal);
                                    fb.addVarint(v);
                                    ok = true;
                                    break;
                                }
                                case "fixed32": {
                                    String s = isNumber ? rawVal : strVal;
                                    int v = parseIntFlexible(s);
                                    fb.addFixed32(v);
                                    ok = true;
                                    break;
                                }
                                case "fixed64": {
                                    String s = isNumber ? rawVal : strVal;
                                    long v = parseLongFlexible(s);
                                    fb.addFixed64(v);
                                    ok = true;
                                    break;
                                }
                                case "bytes_b64": {
                                    String s = isNumber ? rawVal : strVal;
                                    byte[] bytes = Base64.getDecoder().decode(s);
                                    fb.addLengthDelimited(ByteString.copyFrom(bytes));
                                    ok = true;
                                    break;
                                }
                                case "bytes_hex": {
                                    String s = isNumber ? rawVal : strVal;
                                    byte[] bytes = hexToBytes(s);
                                    fb.addLengthDelimited(ByteString.copyFrom(bytes));
                                    ok = true;
                                    break;
                                }
                                case "text": {
                                    String s = isNumber ? rawVal : strVal;
                                    fb.addLengthDelimited(ByteString.copyFrom(s.getBytes(StandardCharsets.UTF_8)));
                                    ok = true;
                                    break;
                                }
                            }
                        }

                        if (ok) {
                            out.mergeField(tag, fb.build());
                            addedAny = true;
                        }
                    }
                }
            }
        } catch (Throwable t) {
            dbg("parse __uf failed: " + t.getMessage());
        }

        // --- B) top-level fuzz_<tag>_<type> : value ---
        try {
            Pattern fuzz = Pattern.compile("\"fuzz_(\\d+)_(varint|fixed32|fixed64|bytes_b64|bytes_hex|text)\"\\s*:\\s*(\"(.*?)\"|-?\\d+)", Pattern.DOTALL);
            Matcher mf = fuzz.matcher(json);
            while (mf.find()) {
                int tag = Integer.parseInt(mf.group(1));
                String type = mf.group(2).toLowerCase(Locale.ROOT);
                String rawVal = mf.group(3);
                String strVal = mf.group(4);
                boolean isNumber = (strVal == null);

                UnknownFieldSet.Field.Builder fb = UnknownFieldSet.Field.newBuilder();
                boolean ok = false;

                switch (type) {
                    case "varint": {
                        long v = isNumber ? Long.parseLong(rawVal) : parseLongFlexible(strVal);
                        fb.addVarint(v);
                        ok = true;
                        break;
                    }
                    case "fixed32": {
                        String s = isNumber ? rawVal : strVal;
                        int v = parseIntFlexible(s);
                        fb.addFixed32(v);
                        ok = true;
                        break;
                    }
                    case "fixed64": {
                        String s = isNumber ? rawVal : strVal;
                        long v = parseLongFlexible(s);
                        fb.addFixed64(v);
                        ok = true;
                        break;
                    }
                    case "bytes_b64": {
                        String s = isNumber ? rawVal : strVal;
                        byte[] bytes = Base64.getDecoder().decode(s);
                        fb.addLengthDelimited(ByteString.copyFrom(bytes));
                        ok = true;
                        break;
                    }
                    case "bytes_hex": {
                        String s = isNumber ? rawVal : strVal;
                        byte[] bytes = hexToBytes(s);
                        fb.addLengthDelimited(ByteString.copyFrom(bytes));
                        ok = true;
                        break;
                    }
                    case "text": {
                        String s = isNumber ? rawVal : strVal;
                        fb.addLengthDelimited(ByteString.copyFrom(s.getBytes(StandardCharsets.UTF_8)));
                        ok = true;
                        break;
                    }
                }

                if (ok) {
                    out.mergeField(tag, fb.build());
                    addedAny = true;
                }
            }
        } catch (Throwable t) {
            dbg("parse fuzz_* failed: " + t.getMessage());
        }

        UnknownFieldSet u = out.build();
        return (addedAny && !u.asMap().isEmpty()) ? u : null;
    }

    private static boolean looksLikeHex(String s) {
        return s != null && s.matches("(?i)^(?:0x)?[0-9a-f]+$");
    }

    private static boolean looksLikeBase64(String s) {
        return s != null && s.matches("^[A-Za-z0-9+/=\\r\\n]+$") && s.length() >= 4;
    }

    /**
     * Find the index of the start '{' for a JSON object field named "key".
     * Returns the index of '{' or -1.
     */
    private static int indexOfKeyObject(String json, String key) {
        Pattern p = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\\{", Pattern.DOTALL);
        Matcher m = p.matcher(json);
        if (m.find()) {
            return m.end() - 1; // position of '{'
        }
        return -1;
    }

    /**
     * Given the index of '{' in a JSON string, return the substring contents between that { ... } at depth 1,
     * without the outer braces, or null if not well-formed.
     */
    private static String extractObjectBodyAt(String json, int braceIdx) {
        int depth = 0;
        int start = -1;
        for (int i = braceIdx; i < json.length(); i++) {
            char c = json.charAt(i);
            if (c == '{') {
                if (depth == 0) start = i + 1;
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return json.substring(start, i);
                }
            } else if (c == '"') {
                // skip strings safely-ish
                i++;
                while (i < json.length()) {
                    char cc = json.charAt(i);
                    if (cc == '\\') { i += 2; continue; }
                    if (cc == '"') break;
                    i++;
                }
            }
        }
        return null;
    }

    private static int parseIntFlexible(String s) {
        try {
            if (s.startsWith("0x") || s.startsWith("0X")) {
                return (int) Long.parseLong(s.substring(2), 16);
            }
            return Integer.parseInt(s);
        } catch (Exception e) {
            return 0;
        }
    }

    private static long parseLongFlexible(String s) {
        try {
            if (s.startsWith("0x") || s.startsWith("0X")) {
                return Long.parseLong(s.substring(2), 16);
            }
            return Long.parseLong(s);
        } catch (Exception e) {
            return 0L;
        }
    }

    private static byte[] hexToBytes(String hex) {
        String h = hex.replaceAll("\\s+", "");
        if (h.startsWith("0x") || h.startsWith("0X")) h = h.substring(2);
        int len = h.length();
        if ((len & 1) == 1) h = "0" + h; // pad
        int n = h.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            int hi = Character.digit(h.charAt(2 * i), 16);
            int lo = Character.digit(h.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) return new byte[0];
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static boolean looksLikeJson(byte[] bytes) {
        int i = 0;
        while (i < bytes.length && Character.isWhitespace(bytes[i])) i++;
        if (i >= bytes.length) return false;
        byte c = bytes[i];
        return c == '{' || c == '[';
    }

    private static String safePreview(byte[] bytes, int max) {
        int n = Math.min(max, bytes.length);
        String s = new String(bytes, 0, n, StandardCharsets.ISO_8859_1);
        return s.replace("\r", "\\r").replace("\n", "\\n");
    }

    private byte[] grpcFrame(byte[] payload) {
        ByteBuffer buf = ByteBuffer.allocate(payload.length + 5).order(ByteOrder.BIG_ENDIAN);
        buf.put((byte) 0x00); // flags: 0 = uncompressed
        buf.putInt(payload.length);
        buf.put(payload);
        return buf.array();
    }

    // ====================== .proto import (protoc-jar) ======================

    private void addIncludeDir() {
        JFileChooser fc = new JFileChooser();
        fc.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        fc.setDialogTitle("Select include directory for protoc");
        int res = fc.showOpenDialog(mainPanel);
        if (res == JFileChooser.APPROVE_OPTION) {
            File dir = fc.getSelectedFile();
            if (dir != null && dir.isDirectory()) {
                includeDirs.add(dir);
                log.logToOutput("Added include dir: " + dir.getAbsolutePath());
                refreshIncludeDirsArea();
            }
        }
    }

    private void importProtos() {
        JFileChooser fc = new JFileChooser();
        fc.setMultiSelectionEnabled(true);
        fc.setFileSelectionMode(JFileChooser.FILES_ONLY);
        fc.setDialogTitle("Select .proto files");
        int res = fc.showOpenDialog(mainPanel);
        if (res != JFileChooser.APPROVE_OPTION) return;

        File[] files = fc.getSelectedFiles();
        if (files == null || files.length == 0) return;

        Path tmpDir = createTempDir("burp-proto-desc");
        if (tmpDir == null) return;
        File outDesc = tmpDir.resolve("all.desc").toFile();

        List<String> base = new ArrayList<>();
        base.add("--descriptor_set_out=" + outDesc.getAbsolutePath());
        base.add("--include_imports");
        base.add("--experimental_allow_proto3_optional");
        base.add("--include_source_info");
        base.add("--include_std_types");
        synchronized (includeDirs) {
            for (File inc : includeDirs) {
                base.add("--proto_path=" + inc.getAbsolutePath());
            }
        }
        File firstParent = files[0].getParentFile();
        if (firstParent != null && firstParent.isDirectory()) {
            base.add("--proto_path=" + firstParent.getAbsolutePath());
        }
        for (File f : files) base.add(f.getAbsolutePath());

        int code = runProtoc(base);
        if (code != 0) {
            log.logToError("protoc failed with exit code " + code);
            return;
        }
        log.logToOutput("protoc succeeded; descriptor at: " + outDesc.getAbsolutePath() +
                " (size=" + outDesc.length() + ")");
        if (!outDesc.exists() || outDesc.length() == 0) {
            log.logToError("Descriptor file missing/empty: " + outDesc.getAbsolutePath());
            return;
        }

        DescriptorProtos.FileDescriptorSet set = parseDescriptor(outDesc);
        if (set == null) return;
        int added = buildDescriptorsIntoMap(set);
        if (added == 0) {
            log.logToError("Parsed descriptor set but added 0 message types. " +
                    "Check selected .proto(s) and include dirs.");
        } else {
            log.logToOutput("Imported " + files.length + " proto file(s). Added " + added + " message type(s).");
        }
        refreshLoadedTypesArea();
        refreshServiceTree(); // Refresh the new service tree
    }

    private int runProtoc(List<String> base) {
        String[][] tries = { { "-v3.25.3" }, { "-v3.21.12" }, { "-v3.19.6" }, {} };
        for (String[] ver : tries) {
            List<String> args = new ArrayList<>();
            Collections.addAll(args, ver);
            args.addAll(base);
            log.logToOutput("Running protoc: " + String.join(" ", args));
            try {
                int code = Protoc.runProtoc(args.toArray(new String[0]));
                if (code == 0) return 0;
                log.logToError("protoc exit code: " + code + " (trying next)");
            } catch (Exception e) {
                log.logToError("protoc threw: " + e.getMessage());
            }
        }
        return 1;
    }

    private DescriptorProtos.FileDescriptorSet parseDescriptor(File desc) {
        try (FileInputStream fis = new FileInputStream(desc)) {
            DescriptorProtos.FileDescriptorSet set = DescriptorProtos.FileDescriptorSet.parseFrom(fis);
            log.logToOutput("Descriptor set parsed. Files=" + set.getFileCount());
            return set;
        } catch (IOException e) {
            log.logToError("Failed parsing descriptor: " + e.getMessage());
            return null;
        }
    }

    private int buildDescriptorsIntoMap(DescriptorProtos.FileDescriptorSet set) {
        // Clear previous state
        messageTypes.clear();
        fileDescriptors.clear();

        int added = 0;
        Map<String, Descriptors.FileDescriptor> built = new HashMap<>();
        boolean progress = true;
        while (progress) {
            progress = false;
            for (DescriptorProtos.FileDescriptorProto fdp : set.getFileList()) {
                if (built.containsKey(fdp.getName())) continue;
                List<Descriptors.FileDescriptor> deps = new ArrayList<>();
                boolean missing = false;
                for (String dep : fdp.getDependencyList()) {
                    Descriptors.FileDescriptor d = built.get(dep);
                    if (d == null) { missing = true; break; }
                    deps.add(d);
                }
                if (missing) continue;
                try {
                    Descriptors.FileDescriptor fd = Descriptors.FileDescriptor.buildFrom(
                            fdp, deps.toArray(new Descriptors.FileDescriptor[0]));
                    built.put(fdp.getName(), fd);
                    fileDescriptors.add(fd); // Store the file descriptor
                    for (Descriptors.Descriptor md : fd.getMessageTypes()) {
                        messageTypes.put(md.getFullName(), md);
                        added++;
                    }
                    progress = true;
                } catch (Descriptors.DescriptorValidationException e) {
                    log.logToError("DescriptorValidationException for " + fdp.getName() + ": " + e.getMessage());
                }
            }
        }
        return added;
    }

    // ====================== Payload extraction/decoding ======================

    private byte[] extractDecodedGrpcPayload(HttpRequestResponse hrr, StringBuilder diag) {
        boolean fromRequest = hrr.request() != null && hrr.request().body() != null && hrr.request().body().length() > 0;
        HttpRequest req = hrr.request();
        HttpResponse res = hrr.response();

        String ct = null;
        if (fromRequest && req != null) ct = header(req, "content-type");
        if (ct == null && res != null) ct = header(res, "content-type");
        if (ct == null) ct = "";
        diag.append("// Content-Type: ").append(ct).append("\n");

        byte[] bodyBytes;
        if (fromRequest) {
            bodyBytes = req.body().getBytes();
            diag.append("// Using request body, length=").append(bodyBytes.length).append("\n");
        } else if (res != null && res.body() != null) {
            bodyBytes = res.body().getBytes();
            diag.append("// Using response body, length=").append(bodyBytes.length).append("\n");
        } else {
            diag.append("// No body found.\n");
            return null;
        }

        String ctl = ct.toLowerCase(Locale.ROOT);
        boolean isGrpcWebText = ctl.contains("grpc-web-text");
        boolean isGrpcWeb = ctl.contains("grpc-web");
        if (isGrpcWebText) {
            String s = new String(bodyBytes, StandardCharsets.ISO_8859_1).replaceAll("\\s+", "");
            try {
                bodyBytes = Base64.getDecoder().decode(s);
                diag.append("// grpc-web-text detected, base64-decoded length=").append(bodyBytes.length).append("\n");
            } catch (IllegalArgumentException iae) {
                diag.append("// base64 decode failed: ").append(iae.getMessage()).append("\n");
                return null;
            }
        } else if (isGrpcWeb) {
            diag.append("// grpc-web binary detected.\n");
        } else if (ctl.contains("application/grpc")) {
            diag.append("// application/grpc detected.\n");
        } else {
            diag.append("// Unknown content-type; attempting gRPC frame parse anyway.\n");
        }

        if (bodyBytes.length < 5) {
            diag.append("// Body <5 bytes; using raw fallback.\n");
            return bodyBytes;
        }

        int idx = 0;
        int maxFrames = 4;
        while (idx + 5 <= bodyBytes.length && maxFrames-- > 0) {
            int flags = bodyBytes[idx] & 0xFF;
            int len = ByteBuffer.wrap(bodyBytes, idx + 1, 4).order(ByteOrder.BIG_ENDIAN).getInt();
            boolean isTrailer = (flags & 0x80) == 0x80; // grpc-web trailers

            diag.append(String.format("// Frame @%d: flags=0x%02x len=%d\n", idx, flags, len));
            if (idx + 5 + len > bodyBytes.length) {
                diag.append(String.format("// Incomplete frame (need %d, have %d)\n", 5 + len, bodyBytes.length - idx));
                break;
            }

            if (isTrailer) {
                idx += 5 + len;
                continue;
            }

            byte[] payload = Arrays.copyOfRange(bodyBytes, idx + 5, idx + 5 + len);
            boolean compressed = (flags & 0x01) == 0x01;
            if (compressed) {
                String enc = fromRequest ?
                        header(req, "grpc-encoding") : header(res, "grpc-encoding");
                if (enc == null) enc = "";
                diag.append("// Compressed=1, grpc-encoding=").append(enc).append("\n");
                if (enc.equalsIgnoreCase("gzip")) {
                    try {
                        payload = gunzip(payload);
                        diag.append("// GZIP decompressed length=").append(payload.length).append("\n");
                    } catch (IOException ioe) {
                        diag.append("// GZIP inflate failed: ").append(ioe.getMessage()).append("\n");
                        return null;
                    }
                } else {
                    diag.append("// Unsupported compression: ").append(enc).append("\n");
                    return null;
                }
            }
            return payload;
        }

        diag.append("// No valid data frame found; using raw fallback.\n");
        return bodyBytes;
    }

    private byte[] extractRawBody(HttpRequestResponse hrr, StringBuilder diag) {
        HttpRequest req = hrr.request();
        HttpResponse res = hrr.response();
        if (req != null && req.body() != null && req.body().length() > 0) {
            byte[] b = req.body().getBytes();
            diag.append("// RAW: using request body, len=").append(b.length).append("\n");
            return b;
        }
        if (res != null && res.body() != null && res.body().length() > 0) {
            byte[] b = res.body().getBytes();
            diag.append("// RAW: using response body, len=").append(b.length).append("\n");
            return b;
        }
        diag.append("// RAW: no body found.\n");
        return null;
    }

    private String header(HttpRequest req, String name) {
        if (req == null) return null;
        for (HttpHeader h : req.headers()) {
            if (h.name().equalsIgnoreCase(name)) return h.value();
        }
        return null;
    }

    private String header(HttpResponse res, String name) {
        if (res == null) return null;
        for (HttpHeader h : res.headers()) {
            if (h.name().equalsIgnoreCase(name)) return h.value();
        }
        return null;
    }

    private static byte[] gunzip(byte[] in) throws IOException {
        try (InputStream bais = new ByteArrayInputStream(in);
             GZIPInputStream gis = new GZIPInputStream(bais)) {
            byte[] buf = new byte[8192];
            int r;
            java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
            while ((r = gis.read(buf)) != -1) {
                baos.write(buf, 0, r);
            }
            return baos.toByteArray();
        }
    }

    // ====================== Request Generator (New) ======================

    private void refreshServiceTree() {
        DefaultMutableTreeNode root = new DefaultMutableTreeNode("Services");
        for (Descriptors.FileDescriptor fd : fileDescriptors) {
            for (Descriptors.ServiceDescriptor service : fd.getServices()) {
                // Filter out Google's standard services to reduce noise
                if (service.getFullName().startsWith("google.")) {
                    continue;
                }
                DefaultMutableTreeNode serviceNode = new DefaultMutableTreeNode(service.getFullName());
                for (Descriptors.MethodDescriptor method : service.getMethods()) {
                    // Store the method descriptor itself in the node for later use
                    DefaultMutableTreeNode methodNode = new DefaultMutableTreeNode(method);
                    serviceNode.add(methodNode);
                }
                if (serviceNode.getChildCount() > 0) {
                    root.add(serviceNode);
                }
            }
        }
        serviceTree.setModel(new DefaultTreeModel(root));
        log.logToOutput("Service tree refreshed.");
    }

    /**
     * Recursively constructs a default instance of a message, creating default instances
     * for nested messages instead of leaving them null.
     */
    private DynamicMessage createDeepDefaultInstance(Descriptors.Descriptor descriptor, int maxDepth) {
        if (maxDepth <= 0) {
            return DynamicMessage.getDefaultInstance(descriptor);
        }

        DynamicMessage.Builder builder = DynamicMessage.newBuilder(descriptor);
        for (Descriptors.FieldDescriptor field : descriptor.getFields()) {
            if (field.getJavaType() == Descriptors.FieldDescriptor.JavaType.MESSAGE && !field.isRepeated()) {
                builder.setField(field, createDeepDefaultInstance(field.getMessageType(), maxDepth - 1));
            }
        }
        return builder.build();
    }


    private void createRequestInRepeater() {
        // 1. Get selected method
        TreePath selectedPath = serviceTree.getSelectionPath();
        if (selectedPath == null) {
            JOptionPane.showMessageDialog(mainPanel, "Please select a method from the service tree.", "No Method Selected", JOptionPane.WARNING_MESSAGE);
            return;
        }

        DefaultMutableTreeNode selectedNode = (DefaultMutableTreeNode) selectedPath.getLastPathComponent();
        if (!(selectedNode.getUserObject() instanceof Descriptors.MethodDescriptor)) {
            JOptionPane.showMessageDialog(mainPanel, "Please select a method, not a service.", "Select a Method", JOptionPane.WARNING_MESSAGE);
            return;
        }
        Descriptors.MethodDescriptor method = (Descriptors.MethodDescriptor) selectedNode.getUserObject();

        // 2. Get target info
        String protocol = (String) protocolComboBox.getSelectedItem();
        String host = hostField.getText().trim();
        int port = (int) portSpinner.getValue();
        if (host.isEmpty()) {
            JOptionPane.showMessageDialog(mainPanel, "Host cannot be empty.", "Missing Host", JOptionPane.WARNING_MESSAGE);
            return;
        }

        // 3. Create JSON template from default message instance
        Descriptors.Descriptor requestType = method.getInputType();
        DynamicMessage defaultInstance = createDeepDefaultInstance(requestType, 5); // Use new recursive builder
        String jsonTemplate;
        try {
            jsonTemplate = JsonFormat.printer().includingDefaultValueFields().print(defaultInstance);
        } catch (Exception e) {
            log.logToError("Failed to create JSON template: " + e.getMessage(), e);
            JOptionPane.showMessageDialog(mainPanel, "Failed to create JSON template: " + e.getMessage(), "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        // 4. Construct the request
        String fullPath = "/" + method.getService().getFullName() + "/" + method.getName();
        String url = protocol + "://" + host + ":" + port + fullPath;

        // Workaround for potential Burp API bug: start with a request that has headers, then modify it.
        HttpRequest templateRequest = HttpRequest.httpRequestFromUrl(url);

        // Create the list of headers we want to ensure are present.
        List<HttpHeader> headers = new ArrayList<>();
        headers.add(HttpHeader.httpHeader("Content-Type", "application/json"));
        headers.add(HttpHeader.httpHeader("TE", "trailers"));
        headers.add(HttpHeader.httpHeader("User-Agent", "BurpProtoDecoder/1.0"));
        headers.add(HttpHeader.httpHeader(H_PROTO_TYPE, requestType.getFullName()));
        headers.add(HttpHeader.httpHeader(H_PROTO_MODE, "framed"));
        headers.add(HttpHeader.httpHeader(H_PROTO_ORIG_CT, "application/grpc"));
        headers.add(HttpHeader.httpHeader(H_PROTO_AUTO, "1"));

        // Overwrite/add our specific headers. This works because the initial
        // request is not "empty" and we avoid the internal Burp bug.
        for (HttpHeader header : headers) {
            templateRequest = templateRequest.withHeader(header);
        }

        // Finally, set the method and body.
        templateRequest = templateRequest.withMethod("POST")
                .withBody(ByteArray.byteArray(jsonTemplate));


        // 5. Send to Repeater
        try {
            api.repeater().sendToRepeater(templateRequest, "gRPC - " + method.getName());
            log.logToOutput("Created request for " + method.getFullName() + " in Repeater.");
        } catch (Throwable t) {
            log.logToError("Failed to send request to Repeater: " + t.getMessage(), t);
        }
    }


    // ====================== Helpers ======================

    private Path createTempDir(String prefix) {
        try {
            return Files.createTempDirectory(prefix);
        } catch (IOException e) {
            log.logToError("Failed to create temp dir: " + e.getMessage());
            return null;
        }
    }

    private void dbg(String msg) {
        if (DEBUG) log.logToOutput("[DEBUG] " + msg);
    }
}