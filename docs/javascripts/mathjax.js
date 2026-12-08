// MathJax for the labs' few formulas (Lab 15's token size). pymdownx.arithmatex marks each
// formula with the "arithmatex" class, and MathJax typesets only those. Single dollar signs
// are not math anywhere (see mkdocs.yml): machine and managed service accounts end in "$"
// (WEB01$, gmsa-reports$), and two of them in one paragraph would be typeset as math.
window.MathJax = {
  tex: {
    inlineMath: [["\\(", "\\)"]],
    displayMath: [["\\[", "\\]"]],
    processEscapes: true,
    processEnvironments: true
  },
  options: {
    ignoreHtmlClass: ".*|",
    processHtmlClass: "arithmatex"
  }
};

document$.subscribe(() => {
  MathJax.startup.output.clearCache();
  MathJax.typesetClear();
  MathJax.texReset();
  MathJax.typesetPromise();
});
