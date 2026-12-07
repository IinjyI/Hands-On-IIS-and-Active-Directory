// The lab notebooks render their own LaTeX as plain HTML via nbconvert, not
// through mkdocs' markdown pipeline, so this config scans the whole page rather
// than only text wrapped by pymdownx.arithmatex. Single dollar signs are NOT
// inline math here: machine and managed service accounts end in "$" (WEB01$,
// gmsa-reports$), and two of them in one paragraph would be typeset as maths.
window.MathJax = {
  tex: {
    inlineMath: [["\\(", "\\)"]],
    displayMath: [["\\[", "\\]"], ["$$", "$$"]],
    processEscapes: true,
    processEnvironments: true
  },
  options: {
    skipHtmlTags: ["script", "noscript", "style", "textarea", "pre", "code"]
  }
};

document$.subscribe(() => {
  MathJax.startup.output.clearCache();
  MathJax.typesetClear();
  MathJax.texReset();
  MathJax.typesetPromise();
});
