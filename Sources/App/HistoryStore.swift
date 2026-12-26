import Foundation
import Combine

@MainActor
final class HistoryStore: ObservableObject {
    private static let key = "history.events"
    private static let limit = 200

    @Published private(set) var events: [HistoryEvent]
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        events = defaults.data(forKey: Self.key)
            .flatMap { try? JSONDecoder().decode([HistoryEvent].self, from: $0) } ?? []
    }

    func add(_ severity: Severity, _ title: String, _ detail: String = "") {
        events.insert(HistoryEvent(severity: severity, title: title, detail: detail), at: 0)
        if events.count > Self.limit { events.removeLast(events.count - Self.limit) }
        save()
    }

    func clear() {
        events = []
        save()
    }

    private func save() {
        if let data = try? JSONEncoder().encode(events) { defaults.set(data, forKey: Self.key) }
    }
}
