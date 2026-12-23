"""End-to-end local demonstration, all people, messages and files are fictitious."""
import argparse
import json
import tempfile
from pathlib import Path
from archive import media_id, parse, private_dir, recall_target, require, save
from bridge import get_one_media, publish, pull_one
from clean import run


def event(seq, text='样例内容', kind='text', value=None, mid=None, room='test-room', **extra):
    mid = mid or 'msg-'+str(seq)
    payload = {'msgid':mid, 'roomid':room, 'msgtime':1740000000000+seq,
               'msgtype':kind, 'action':'recall' if kind=='revoke' else 'send',
               'from':'actor-a', 'tolist':['actor-b'], kind:value if value is not None else {'content':text}}
    payload.update(extra)
    return {'seq':seq, 'msgid':mid, 'decrypted':payload}


class Fictional:
    corp,scope='sample-tenant','pilot-group-v1'
    content=b'fictional attachment'
    def __init__(self, events):
        self.events=events

    def page(self,after,limit):
        return [e for e in self.events if e['seq']>after][:limit]

    def decrypt(self,envelope):
        return envelope['decrypted']

    def permitted(self,message):
        return message.get('roomid')=='test-room'

    def permitted_recall(self,message,known):
        target=recall_target(message)
        return self.permitted(message) or (known and any(
            e['msgid']==target and self.permitted(e['decrypted']) for e in self.events))

    def chunks(self,fid):
        yield self.content[:4]
        yield self.content[4:]

    def verify(self,fid,path):
        return path.read_bytes()==self.content


def profile():
    return dict(corp=Fictional.corp, scope=Fictional.scope, rooms=['test-room'],
                restrict=['msg-4'], signals={'payment_claim':['已付款'], 'correction':['更正']})


def example(root):
    root=Path(root)
    require(not root.exists(), 'NEW_DIRECTORY_REQUIRED')
    private_dir(root)
    config,source,state=root/'example.json',root/'source',root/'private'
    save(config,profile())
    provider=Fictional([
        event(1,'已付款，凭证稍后补。'),
        event(3,kind='file',value={'sdkfileid':'test-file','filename':'example.txt'}),
        event(4,'虚构私密文本'),
        event(5,kind='future_type'),
        event(6,'已付款，凭证稍后补。'),
        event(7,room='unselected')])
    pull_one(source,provider)
    snapshot=publish(source,provider)
    report=run(config,snapshot,state)
    rows=parse((state/'queue.json').read_bytes())['queue']['records']
    key,row=next((key,r) for key,r in rows.items() if r['seq']==1)
    save(root/'first-review.json', dict(generation=report['generation'],
         items=[dict(key=key,version=row['version'],decision='needs_proof')]))
    run(config,snapshot,state,root/'first-review.json')
    get_one_media(source,provider,media_id(provider.corp,'msg-3','test-file'),1024)
    late=run(config,publish(source,provider),state)
    provider.events += [event(8,kind='revoke',value={'pre_msgid':'msg-1'}),
                        event(9,'更正，等待凭证再核实。')]
    pull_one(source,provider)
    final=run(config,publish(source,provider),state)
    replay=run(config,snapshot,state)
    require(report['source_seq']==late['source_seq']==7 and report['queue_max_seq']==6 and
            late['changes']=={'changed':1} and final['changes']['review_invalidated']==1
            and not replay['changes'] and final['statuses']==replay['statuses'], 'UNEXPECTED_RESULT')
    return {'initial':report,'late_media':late,'recall':final,'replay':replay}


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--out',type=Path)
    dest=parser.parse_args().out
    if dest:
        result=example(dest)
    else:
        with tempfile.TemporaryDirectory() as work:
            result=example(Path(work)/'trial')
    print(json.dumps(result,sort_keys=True,indent=2))
