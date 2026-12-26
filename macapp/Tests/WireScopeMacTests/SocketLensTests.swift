import Foundation
import SwiftUI
import Testing
@testable import WireScopeMac

@Test("Socket lens: all nine predicates combine on the SAME visible remote row")
func lensTypedFilters() throws {
    let f = try SocketLensFilter([.process:"BROWSER, Editor", .pid:"101,102", .host:"203.0.113.0/24",
                                  .port:"00443", .localPort:"51000", .transport:"tcp", .state:"established",
                                  .family:"IPv4", .path:"direct"])
    #expect(f.activeFields.count == 9)
    #expect(LensDemo.frames[0].visible(f)?.map(\.process) == ["Browser"])
    #expect(LensDemo.frames[1].visible(f)?.isEmpty == true)
    #expect(LensDemo.frames[2].visible(f) == nil)
    #expect(LensDemo.frames[4].visible(f)?.map(\.process) == ["Browser"])
}

@Test("A bad token never clears the last active filter; reset clears both")
func lensValidation() {
    var c = LensControls()
    c.draft = [.port: "443"]; c.apply()
    #expect(c.applied.activeFields == [.port])
    for (field, invalid): (LensField,String) in [
        (.port,"0"), (.localPort,"65536"), (.pid,"2147483648"), (.transport,"TLS"), (.family,"v6"),
        (.process,"Browser,,Editor"), (.path,"maybe"), (.state,"A\nB"), (.host,"203.0.113.8/24"),
        (.host,"bad--.invalid"), (.host,"999.3.2.1"), (.host,"[host.test]"), (.host,"2001:db8::%en0"),
        (.host,"bad\u{0}host"), (.host,"/"), (.process,Array(repeating:"A",count:33).joined(separator:","))
    ] {
        c.draft = [field:invalid]; c.apply()
        #expect(c.errorField == field)
        #expect(c.applied.activeFields == [.port])
    }
    c.clear()
    #expect(c.errorField == nil && c.draft.isEmpty && c.applied.activeFields.isEmpty)
}

@Test("IPv6 prefixes are literal, family-specific and never require a DNS lookup")
func lensAddresses() throws {
    func withEndpoint(_ host: String?, _ domain: String? = nil) -> LiveConnection {
        LiveConnection(process:"Editor",pid:103,user:nil,fd:"4",family:"IPv6",protocolName:"TCP",
                       local:.init(host:"::1",port:"4"),remote:host.map { .init(host:$0,port:"443") },
                       state:"ESTABLISHED",path:"direct",connectionID:nil,appID:nil,endpointID:nil,
                       classification:nil,domain:domain,confidence:nil,evidenceIDs:nil,visibilityLimitations:nil)
    }
    let row = withEndpoint("2001:db8::9")
    #expect(try SocketLensFilter([.host:"[2001:db8::9]"]).matches(row))
    #expect(try SocketLensFilter([.host:"2001:db8::8/127"]).matches(row))
    #expect(try !SocketLensFilter([.host:"2001:db8::a/127"]).matches(row))
    #expect(try SocketLensFilter([.host:"::/0"]).matches(row))
    #expect(try !SocketLensFilter([.host:"0.0.0.0/0"]).matches(row))
    #expect(try SocketLensFilter([.host:"shop.example.test"]).matches(withEndpoint("SHOP.EXAMPLE.TEST.")))
    #expect(try !SocketLensFilter([.host:"shop.example.test"]).matches(withEndpoint("203.0.113.10","shop.example.test")))
    #expect(try !SocketLensFilter([.host:"shop.example.test"]).matches(withEndpoint("shop.example.test%not-a-zone")))
    #expect(!SocketLensFilter.empty.matches(withEndpoint(nil)))
}

@Test("Offline replay retains gaps, re-baselines, and differentiates leaving a filter")
func lensReplay() throws {
    let f = try SocketLensFilter([.process: "Browser, Editor",.transport: "TCP",.port: "443"])
    #expect(LensDemo.frames.map { $0.visible(f)?.count } == [2,2,nil,1,2])
    #expect(LensDemo.changes(at:1,filter:f) == .init(appeared:1,disappeared:1,changed:1,leftFilter:0))
    #expect(LensDemo.changes(at:2,filter:f) == nil && LensDemo.changes(at:3,filter:f) == nil)
    #expect(LensDemo.changes(at:4,filter:f) == .init(appeared:1,disappeared:0,changed:0,leftFilter:0))
    let state = try SocketLensFilter([.process:"Browser",.state:"ESTABLISHED"])
    #expect(LensDemo.changes(at:1,filter:state) == .init(appeared:0,disappeared:0,changed:0,leftFilter:1))
    #expect(LensFrame(snapshot:nil).visible(f) == nil)
}

@Test("A missing collector or an empty snapshot is not zero; captured rows are bounded evidence")
func lensCapturedAvailability() throws {
    let base = try #require(LensDemo.frames[0].rows?.first)
    let obj = try JSONSerialization.jsonObject(with: JSONEncoder().encode(base))
    func frame(_ rows:[Any], _ disabled: Bool = false, _ failed: Bool = false) throws -> LensFrame {
        let json:[String:Any] = [
            "sequence":1,"timestamp":"2026-01-01T10:00:00Z","status":"offline","collection_ms":1,
            "connections":rows, "connection_summary":["visible":rows.count,"total":rows.count,"remote":rows.count,"applications":1,"opened":0,"closed":0],
            "rates":["rx_bytes_per_second":0,"tx_bytes_per_second":0],"history":["rx_bytes_per_second":[],"tx_bytes_per_second":[]],
            "interfaces":[],"routes":[],"dns":[],"vpn":[:],"proxy":[:],"warnings":failed ? [["code":"collector_failed","message":"fixture"]] : [],
            "capabilities":["capabilities":["connections":["available":!disabled]]],"truncated":false
        ]
        return LensFrame(snapshot: try JSONDecoder().decode(LiveSnapshot.self, from: JSONSerialization.data(withJSONObject: json)))
    }
    #expect(try frame([]).rows == nil)
    #expect(try frame([obj], true).rows == nil)
    #expect(try frame([obj], false, true).rows == nil)
    #expect(try frame([obj]).visible(.empty)?.count == 1)
    #expect(try frame([obj]).partial)
}

@MainActor
@Test("Socket lens lays out in English and Russian offscreen without constructing a workspace")
func lensOffscreen() {
    for lng in ["en","ru"] {
        for source: SocketLensView.Source in [.demo,.captured(.init(nil),timestamp:nil)] {
            let v = NSHostingView(rootView: SocketLensView(source:source).environment(\.locale,Locale(identifier:lng)).frame(width:700,height:540))
            #expect(v.window == nil && v.fittingSize.width == 700 && v.fittingSize.height == 540)
        }
    }
}
