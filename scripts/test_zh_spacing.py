import unittest

from scripts.zh_spacing import space_markdown


class ZhSpacingTest(unittest.TestCase):
    def test_spaces_words_and_numbers(self):
        self.assertEqual(
            space_markdown("使用eBPF跟踪3个函数\n"),
            "使用 eBPF 跟踪 3 个函数\n",
        )

    def test_keeps_existing_spaces_and_punctuation(self):
        text = "使用 eBPF（扩展的 BPF）跟踪，结果见 Linux 5.15。\n"
        self.assertEqual(space_markdown(text), text)

    def test_leaves_code_links_and_urls(self):
        text = (
            "调用`bpf_printk`输出\n"
            "见[教程](src/1-helloworld/README.zh.md#运行eBPF程序)和https://eunomia.dev/zh/教程\n"
            "<a href=\"x\">链接</a>\n"
        )
        self.assertEqual(
            space_markdown(text),
            "调用`bpf_printk`输出\n"
            "见[教程](src/1-helloworld/README.zh.md#运行eBPF程序)和https://eunomia.dev/zh/教程\n"
            "<a href=\"x\">链接</a>\n",
        )

    def test_leaves_fenced_and_indented_code(self):
        text = "```c\n// 打印pid\n```\n    printf(\"进程pid\");\n"
        self.assertEqual(space_markdown(text), text)

    def test_leaves_section_headings_but_spaces_title(self):
        text = "# eBPF教程\n\n## 运行eBPF程序\n"
        self.assertEqual(space_markdown(text), "# eBPF 教程\n\n## 运行eBPF程序\n")


if __name__ == "__main__":
    unittest.main()
