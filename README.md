# **gRPC Proto Decoder for Burp Suite**

A Burp Suite extension to decode, manipulate, and test gRPC traffic. This tool bridges the gap between Burp's HTTP-centric view and the binary Protobuf format used by gRPC, allowing for effective security testing of modern APIs.  
It enables testers to view gRPC requests as human-readable JSON, modify them on the fly, and generate new requests directly from .proto files, fully integrating with Burp's core tools like Repeater, Intruder, and Scanner.  
\<\!-- It's recommended to replace this with an actual screenshot of the extension UI \--\>

## **Features**

* **JSON Decoding/Encoding**: Automatically decodes binary Protobuf messages into JSON for viewing and editing, and re-encodes them before sending.  
* **Request Generator**: Parses imported .proto files to discover services and methods, allowing you to generate template requests directly within Burp without needing an external client.  
* **Repeater Integration**: Send decoded JSON requests to Repeater, edit them, and have them automatically re-encoded on the fly.  
* **Intruder Integration**: Fuzz gRPC endpoints by setting payload positions within the decoded JSON message.  
* Scanner Integration: Enable Burp's active scanner to audit gRPC endpoints by defining insertion points in Intruder.  
  \-gRPC-Web Support: Automatically handles both standard gRPC and gRPC-Web traffic (application/grpc-web and application/grpc-web-text).

## **Installation**

1. **Build the JAR**: Clone the repository and build the extension using Maven:  

       Requires:    
   Java JDK 17** or newer

   Apache Maven 3.9.11** or newer
   
   mvn clean package

3. **Load in Burp**: In Burp Suite, go to the **Extensions** tab, click **Add**, and select the generated JAR file from the target/ directory.

## **Usage Guide**

### **1\. Setup & Configuration**

You have two primary ways to begin testing: capturing existing traffic or generating new requests directly from the extension.

#### **A. Capturing Existing Traffic**

This method is useful when you want to observe how a client application interacts with the server.

1. **Configure Proxy**: Set up an API client like Postman or Insomnia to use Burp as an upstream proxy (e.g., 127.0.0.1:8080).  
2. **Capture Requests**: Use the API client to make calls to your gRPC service. The requests will appear in Burp's **Proxy \> HTTP history** tab.  
3. **Send to Repeater**: Right-click the requests you want to test and select "**Send to Repeater**" to have a clean copy to work with.

#### **B. Extension Setup**

You must configure the extension with your application's .proto files to enable decoding and request generation. **This must be done in the correct order.**

1. **Add Include Directories (First, If Necessary)**: If your .proto files use import statements, you must perform this step first. Click the **Add include dir** button and select the root folder that contains the imported files.  
   * **Tip**: For complex projects, if you have trouble with imports, you may need to add a broader folder like your project's root or even the drive root (e.g., C:\\) as a last resort.  
2. **Import .proto Files**: Once include directories are set, click **Import .proto files** and select your application's protos. The "Loaded message types" and "Request Generator" areas will then populate.

### **2\. Generating & Testing Requests**

#### **A. Generating New Requests**

This feature allows you to create requests directly from the extension without needing an external client.

1. **Set Target**: In the **Request Generator** panel, enter the server's protocol, host, and port.  
2. **Select Method**: Browse the service tree and select the specific RPC method you want to test.  
3. **Create Request**: Click **Create Request in Repeater**. A new Repeater tab will open with a full JSON template for that method, ready to be edited and sent.

#### **B. Decoding and Manual Testing**

This is the main loop for inspecting and modifying captured or generated requests.

1. **Map the Endpoint (First Time Only)**: For a captured request, right-click it in Repeater and use **Decode gRPC as...** to select the correct message type. This creates a permanent mapping that the extension uses for automatic re-encoding.  
2. **Test in Repeater**: For requests that need manual editing, right-click and select **Open decoded JSON in Repeater**. You can edit the JSON values directly, and when you click **Send**, the extension will automatically re-encode it to the binary Protobuf format.

### **3\. Automated Testing with Intruder and Scanner**

This extension enables Burp's automated tools to work with gRPC.

#### **A. Fuzzing with Intruder**

1. **Send to Intruder**: From a Repeater tab with a JSON request, right-click and **Send to Intruder**.  
2. **Set Positions**: In the **Intruder \> Positions** tab, clear the default markers and add insertion points (§) only around the JSON **values** you want to fuzz.  
3. **Run Attack**: Configure your payloads and start the attack. The extension will auto-encode every request.

#### **B. Scanning with the Scanner**

This workflow leverages Burp Scanner and builds directly on the Intruder setup.

1. **Enable Scanner Mode**: In the **gRPC Proto Decoder** tab, check the **Enable gRPC re-encoding for Scanner** box.  
2. **Configure Intruder First**: Set up your request in Intruder with defined insertion points as described above. This is a **mandatory prerequisite**, as it tells the scanner where to place its payloads.  
3. **Launch the Scan**: Go to the Intruder tab, right-click the request, and select **Scan defined insertion points**.  
4. **Monitor**: Burp Scanner will now run its audit checks against the specified insertion points, with the extension handling all encoding in the background.

### **A Note on Cleartext (h2c)**

Burp Suite does not support **gRPC over cleartext** (h2c), which is an unencrypted HTTP/2 connection. This is because modern browsers have altogether skipped implementing this less-secure protocol, focusing exclusively on encrypted HTTP/2. Since Burp is primarily a web proxy designed to mimic browser behavior, it also prioritizes encrypted traffic and lacks the ability to upgrade a cleartext connection to HTTP/2.
