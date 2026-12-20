import unittest

from netcheck import completion


class CompletionTests(unittest.TestCase):
    def test_shells_contain_new_options(self):
        for shell in completion.SHELLS:
            text = completion.script(shell)
            self.assertTrue(text.strip())
            for option in ("--watch", "--dns-server", "--dns-timeout", "--stun-timeout", "--completion"):
                self.assertIn(option[2:], text)

    def test_bash_special_values(self):
        text = completion.script("bash")
        self.assertIn("complete -F _netcheck_completions netcheck", text)
        self.assertIn("ru en auto", text)
        self.assertIn("bash zsh fish powershell", text)

    def test_zsh_special_values(self):
        text = completion.script("zsh")
        self.assertIn("#compdef netcheck", text)
        self.assertIn("compdef _netcheck netcheck", text)

    def test_fish_and_powershell(self):
        self.assertIn("complete -c netcheck", completion.script("fish"))
        self.assertIn("Register-ArgumentCompleter", completion.script("powershell"))

    def test_unsupported_shell(self):
        with self.assertRaises(ValueError):
            completion.script("cmd")


if __name__ == "__main__":
    unittest.main()
