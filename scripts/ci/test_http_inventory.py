"""The reviewed method and handler must still apply at the same path."""
from pathlib import Path
import unittest

from http_inventory import check, inventory, mounts, registrations


class HttpInventoryTests(unittest.TestCase):
    def test_full_source_agrees_with_the_operation_matrix(self):
        root = Path(__file__).resolve().parents[2]
        rows = (root / "docs/QUORUM.md").read_text().splitlines()
        actual = list(inventory(root / "crates/iams-server/src"))
        self.assertEqual(check(rows, actual), len(actual))
        self.assertIn(("app", "GET", "/authorize", "oidc::authorize"), actual)
        self.assertIn(("routes/scim", "PATCH", "/scim/v2/Users/{id}", "change"), actual)
        self.assertIn(("routes/admin/grant", "POST", "/admin/v1/users/{id}/roles", "assign"), actual)
        for i, replacement in enumerate(["other", "PUT", "/other", "other::method"]):
            edited = list(actual)
            first = list(edited[0])
            first[i] = replacement
            edited[0] = tuple(first)
            with self.assertRaises(ValueError):
                check(rows, edited)
        for bad in (actual[:-1], actual + [actual[0]], []):
            with self.assertRaises(ValueError):
                check(rows, bad)

    def test_chained_methods_and_constants_survive_a_test_module(self):
        routes = '''.route(
            LIST, get(list).post(create),
        )
#[cfg(test)]
mod tests {
    fn example() { let _ = router.route("/ignored", get(fake)); }
}
fn other() {
    router.route("/items/{id}", put(edit).delete(remove)).fallback(missing)
}'''
        self.assertCountEqual(registrations(routes, {"LIST": "/items"}, [], "/v1"), [
            ("GET", "/v1/items", "list"), ("POST", "/v1/items", "create"),
            ("PUT", "/v1/items/{id}", "edit"), ("DELETE", "/v1/items/{id}", "remove"),
            ("FALLBACK", "*", "missing"),
        ])

    def test_unreviewed_forms_require_an_inventory_change(self):
        for source in [
            '.route("/items", any(handler))', '.route(path, get(other))',
            '.route(OTHER, get(list))', '.route("/items",get(list).head(other))',
            '.route_service("/items", other)', '.nest_service("/items", other)',
            '.fallback_service(other)', '.fallback(|| async { "other" })',
        ]:
            with self.subTest(source=source), self.assertRaises(ValueError):
                list(registrations(source, {}, ["/decoy"]))

    def test_changed_or_missing_mount_requires_review(self):
        for source in ['.nest("/new/v1", other)', '.nest("/admin", admin).nest("/other", admin::router())']:
            with self.assertRaises(ValueError):
                mounts({"app": source}, {"PATH": "/scim/v2"})
