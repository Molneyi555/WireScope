import Foundation
import Testing
@testable import WireScopeMac

@Test("Session search combines name and folder terms without changing recency")
func searchSessionsByNameAndFolder() {
    let first = URL(fileURLWithPath: "/Users/test/Office/VPN evening.wsdb")
    let second = URL(fileURLWithPath: "/Users/test/Home/VPN evening.wsdb")
    let third = URL(fileURLWithPath: "/Users/test/Office/Morning.wsdb")
    let urls = [first, second, third]
    #expect(WorkspaceSearch.sessions(urls, matching: "  office VPN  ") == [first])
    #expect(WorkspaceSearch.sessions(urls, matching: "vpn") == [first, second])
    #expect(WorkspaceSearch.sessions(urls, matching: "\n  ") == urls)
    #expect(WorkspaceSearch.sessions(urls, matching: "missing") == [])
}

@Test("Session search handles Unicode names and diacritics")
func searchUnicodeSessions() {
    let russian = URL(fileURLWithPath: "/tmp/Работа/Вечер.wsdb")
    let accented = URL(fileURLWithPath: "/tmp/Café.wsdb")
    #expect(WorkspaceSearch.sessions([russian, accented], matching: "работа вечер") == [russian])
    #expect(WorkspaceSearch.sessions([russian, accented], matching: "cafe") == [accented])
}
