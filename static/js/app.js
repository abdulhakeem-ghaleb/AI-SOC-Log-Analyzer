const root = document.documentElement
const ar = root.lang === 'ar'
const tr = (en, arabic) => ar ? arabic : en
const $ = selector => document.querySelector(selector)
const all = selector => [...document.querySelectorAll(selector)]
const mobile = matchMedia('(max-width:900px)')
root.classList.toggle('light',localStorage.theme === 'light')
function restoreMenu(){
  root.classList.toggle('compact', !mobile.matches && localStorage.menu === 'compact')
}
restoreMenu()
mobile.addEventListener('change',restoreMenu)

document.addEventListener('DOMContentLoaded', () => {
  $('#menu').onclick = () => {
    const compact = root.classList.toggle('compact')
    if(!mobile.matches) localStorage.menu = compact ? 'compact' : 'expanded'
  }
  $('#theme').onclick = () => {
    localStorage.theme = root.classList.toggle('light') ? 'light' : 'dark'
  }
  $('#language').onclick = () => {
    document.cookie = 'language='+(ar?'en':'ar')+'; Path=/; SameSite=Strict; Max-Age=31536000'
    location.replace(location.href)
  }
  const tip = $('#tip')
  function tooltip(event) {
    const item = event.target.closest('[data-tip]')
    tip.hidden = !item
    if(!item) return
    tip.textContent = item.dataset.tip
    const rect = item.getBoundingClientRect()
    tip.style.left = Math.max(6, Math.min((event.clientX || rect.left)+10,innerWidth-tip.offsetWidth-8))+'px'
    tip.style.top = Math.min((event.clientY || rect.top)+15,innerHeight-tip.offsetHeight-6)+'px'
  }
  for(const name of ['pointermove','focusin']) document.addEventListener(name,tooltip)
  for(const name of ['scroll','focusout','pointerleave']) document.addEventListener(name,()=>tip.hidden=true)
  const dialog = $('dialog'), preview = $('#preview')
  function open(title) {
    $('dialog h2').textContent = title
    preview.replaceChildren()
    dialog.showModal()
    dialog.scrollTop = 0
  }
  $('#close').onclick = () => dialog.close()
  all('[data-record]').forEach(button => button.onclick = () => {
    open(tr('Event investigation ','تحقيق الحدث ')+button.textContent)
    preview.append(document.getElementById(button.dataset.record).content.cloneNode(true))
  })
  all('[data-preview]').forEach(button => button.onclick = async () => {
    const name = button.dataset.preview
    open(name)
    const target = document.createElement('div')
    preview.append(target)
    const url = '/files/'+encodeURIComponent(name)
    if(name.endsWith('.png')){
      const image = new Image()
      image.alt = name
      image.src = url
      target.append(image)
      return
    }
    target.textContent = tr('Loading…','جارٍ التحميل…')
    try{
      const response = await fetch(url)
      if(!response.ok) throw Error()
      const pre = document.createElement('pre')
      const text = await response.text()
      pre.textContent = text.slice(0,16000)+(text.length>16000?tr('\n… Preview truncated','\n… معاينة مختصرة'):'')
      target.replaceChildren(pre)
    }catch{target.textContent = tr('Preview unavailable','تعذرت المعاينة')}
  })
  if($('#metric')){
    $('#metric').onchange = () => all('[data-metrics]').forEach(row => {
      const value = JSON.parse(row.dataset.metrics)[$('#metric').value]*100
      row.querySelector('strong').textContent = value.toFixed(2)+'%'
      row.querySelector('i').style.setProperty('--w',value+'%')
    })
    $('#km').onchange = () => {
      const key = $('#km').value, bars = all('[data-k]')
      const max = Math.max(...bars.map(bar=>Number(bar.dataset[key])))
      for(const bar of bars){
        const value = Number(bar.dataset[key])
        bar.style.setProperty('--h',85*value/max+'%')
        bar.dataset.tip = 'K'+bar.dataset.k+' · '+key+' '+value.toFixed(5)
      }
    }
    $('#km').onchange()
  }
  if($('#upload')) bindUpload()
})

function bindUpload(){
  const form = $('#upload'), drop = $('#drop'), input = $('#file'), info = $('#info')
  const button = form.querySelector('button'), progress = $('progress')
  let busy = false
  function status(message,error=false){
    info.classList.toggle('error',error)
    info.textContent = message
  }
  function validate(){
    const file = input.files[0]
    let error = ''
    if(!file || !/\.csv$/i.test(file.name)) error=tr('Choose a CSV file.','اختر ملف CSV.')
    else if(!file.size || file.size>=8388608) error=tr('File empty or too large.','الملف فارغ أو يتجاوز الحجم المسموح.')
    button.disabled = !!error
    status(error || file.name+' · '+file.size.toLocaleString()+' B',!!error)
    return !error
  }
  input.onchange = validate
  drop.ondragover = e => {e.preventDefault();drop.classList.add('over')}
  drop.ondragleave = () => drop.classList.remove('over')
  drop.ondrop = e => {
    e.preventDefault()
    drop.classList.remove('over')
    if(busy) return
    if(e.dataTransfer.files.length!==1){
      input.value=''
      button.disabled=true
      return status(tr('Drop one file.','أفلت ملفًا واحدًا.'),true)
    }
    input.files=e.dataTransfer.files
    validate()
  }
  form.onsubmit = e => {
    e.preventDefault()
    if(busy || !validate()) return
    const request = new XMLHttpRequest(), body = new FormData(form)
    busy = button.disabled = input.disabled = true
    progress.hidden=false
    progress.value=0
    request.open('POST','/upload')
    request.upload.onprogress = e => {
      if(e.lengthComputable) progress.value=100*e.loaded/e.total
      status(tr('Uploading… ','جارٍ الرفع… ')+Math.round(progress.value)+'%')
    }
    request.upload.onload = () => {
      progress.removeAttribute('value')
      status(tr('Validating rows and running models…','جارٍ التحقق وتشغيل النماذج…'))
    }
    function fail(message){
      busy = button.disabled = input.disabled = false
      progress.hidden=true
      status(message || tr('Upload failed. Check the file and local server.','تعذر الرفع. تحقق من الملف والخادم المحلي.'),true)
    }
    request.onerror = () => fail()
    request.onload = () => {
      if(request.status===200) {
        sessionStorage.complete='1'
        location.assign('/')
      } else fail(new DOMParser().parseFromString(request.responseText,'text/html').querySelector('[role=alert]')?.textContent)
    }
    request.send(body)
  }
}
document.addEventListener('DOMContentLoaded',()=>{
  if(sessionStorage.complete && $('.source')){
    sessionStorage.removeItem('complete')
    if(!$('.source strong')){
      const done=document.createElement('strong')
      done.setAttribute('role','status')
      done.textContent=tr('Analysis complete','اكتمل التحليل')
      $('.source').append(done)
    }
  }
})
